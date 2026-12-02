"""Streamable HTTP front-end: MCPShield as an HTTP MCP server (both eras).

Modern (``2026-07-28``) requests are self-contained POSTs; the envelope and
the routing headers (``MCP-Protocol-Version``, ``Mcp-Method``, ``Mcp-Name``)
are validated with the SDK's own ladder (``classify_inbound_request``), so the
gateway rejects exactly what a spec-compliant server would. Legacy clients
``initialize`` and get an ``Mcp-Session-Id``; their sessions get a GET stream
for pushed notifications.

Order of checks on every request (cheapest first, nothing parsed before auth):
Host/Origin (DNS rebinding) → API key → body size → JSON → envelope/headers.
Responses are JSON unless something has to be streamed first (progress,
listen streams, legacy server→client requests), then SSE, like the SDK.
"""

from __future__ import annotations

import contextlib
import json
import logging
import secrets
import socket
import time
from collections.abc import Callable, Generator
from typing import Any

import anyio
import uvicorn
from anyio.streams.memory import MemoryObjectSendStream
from mcp.shared.inbound import (
    ERROR_CODE_HTTP_STATUS,
    InboundLadderRejection,
    classify_inbound_request,
    find_duplicated_routing_header,
)
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import Receive, Scope, Send

from mcpshield.auth.api_keys import ApiKeyAuthenticator
from mcpshield.auth.oauth import AuthFailure, OAuthVerifier
from mcpshield.config import HttpDownstream
from mcpshield.errors import ShieldError, ShieldErrorCode
from mcpshield.proxy import jsonrpc
from mcpshield.proxy.core import Gateway
from mcpshield.proxy.downstream import Downstream
from mcpshield.proxy.jsonrpc import JSONObject

log = logging.getLogger(__name__)

SESSION_HEADER = "mcp-session-id"
#: RFC 9728 Protected Resource Metadata (also served with the MCP path appended).
PRM_PATH = "/.well-known/oauth-protected-resource"
_SSE_HEADERS = [
    (b"content-type", b"text/event-stream"),
    (b"cache-control", b"no-cache, no-transform"),
    (b"x-accel-buffering", b"no"),
]
_PING_INTERVAL_S = 15.0
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}
MAX_LEGACY_SESSIONS = 1000
LEGACY_SESSION_IDLE_S = 3600.0


class HttpExchange(Downstream):
    """One modern POST: no unsolicited messages, no server→client requests."""

    transport = "http"


class LegacyHttpSession(Downstream):
    transport = "http"
    can_push = True

    def __init__(self, gateway: Gateway, identity: str) -> None:
        self.id = secrets.token_urlsafe(24)
        super().__init__(gateway, identity, conversation=f"http-session:{self.id}")
        self.last_seen = time.monotonic()
        self._stream: MemoryObjectSendStream[JSONObject] | None = None

    async def push(self, msg: JSONObject) -> None:
        if self._stream is None:
            return  # no GET stream open: legacy clients re-list on reconnect
        with contextlib.suppress(
            anyio.WouldBlock, anyio.ClosedResourceError, anyio.BrokenResourceError
        ):
            self._stream.send_nowait(msg)


def _sse(msg: JSONObject) -> bytes:
    data = json.dumps(msg, ensure_ascii=False, separators=(",", ":"))
    return f"event: message\r\ndata: {data}\r\n\r\n".encode()


class HttpFrontend:
    def __init__(self, gateway: Gateway, cfg: HttpDownstream) -> None:
        self.gateway = gateway
        self.cfg = cfg
        self.auth = ApiKeyAuthenticator(gateway.config.auth.api_keys)
        oauth_cfg = gateway.config.auth.oauth
        self.oauth = OAuthVerifier(oauth_cfg) if oauth_cfg.enabled else None
        self.sessions: dict[str, LegacyHttpSession] = {}
        self.max_bytes = gateway.config.limits.max_message_bytes

    # ------------------------------------------------------------------ ASGI

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            while True:
                msg = await receive()
                if msg["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif msg["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        if scope["type"] != "http":
            return
        path = scope["path"].rstrip("/") or "/"
        if path.startswith(PRM_PATH):
            if self.oauth is None:
                await Response(status_code=404)(scope, receive, send)
            else:
                await JSONResponse(self.oauth.resource_metadata())(scope, receive, send)
            return
        if path == "/healthz":
            await Response("ok", media_type="text/plain")(scope, receive, send)
            return
        if path != self.cfg.path.rstrip("/"):
            await Response(status_code=404)(scope, receive, send)
            return
        await self._mcp(scope, receive, send)

    async def _mcp(self, scope: Scope, receive: Receive, send: Send) -> None:
        req = Request(scope, receive)
        denied = self._check_origin(req)
        if denied is not None:
            await denied(scope, receive, send)
            return
        authorization = req.headers.get("authorization")
        identity = self.auth.identity_for(authorization)
        if identity is None:
            failure: AuthFailure | None = None
            scheme, _, token = (authorization or "").partition(" ")
            if self.oauth is not None and scheme.lower() == "bearer" and token.strip():
                try:
                    identity = await self.oauth.identity_for(token.strip())
                except AuthFailure as f:
                    failure = f
            if identity is None:
                status = failure.status if failure else 401
                if self.oauth is not None:
                    host = req.headers.get("host", "")
                    md_url = f"{req.url.scheme}://{host}{PRM_PATH}{self.cfg.path}"
                    challenge = self.oauth.challenge(md_url, failure)
                else:
                    challenge = 'Bearer realm="mcpshield"'
                message = failure.description if failure else "missing or invalid credentials"
                await _json_error(
                    None,
                    ShieldError(ShieldErrorCode.UNAUTHENTICATED, message),
                    status,
                    {"www-authenticate": challenge},
                )(scope, receive, send)
                return

        sid = req.headers.get(SESSION_HEADER)
        session = self.sessions.get(sid) if sid else None
        if sid and (session is None or session.identity != identity):
            await Response(status_code=404)(scope, receive, send)  # unknown or someone else's
            return
        if session is not None:
            session.last_seen = time.monotonic()

        if req.method == "GET":
            if session is None:
                await Response(status_code=405, headers={"allow": "POST"})(scope, receive, send)
            else:
                await self._get_stream(session, scope, receive, send)
            return
        if req.method == "DELETE":
            if session is None:
                await Response(status_code=405, headers={"allow": "POST"})(scope, receive, send)
            else:
                self._end_session(session)
                await Response(status_code=200)(scope, receive, send)
            return
        if req.method != "POST":
            await Response(status_code=405, headers={"allow": "POST"})(scope, receive, send)
            return
        await self._post(req, identity, session, scope, receive, send)

    # ------------------------------------------------------------------ POST

    async def _post(
        self,
        req: Request,
        identity: str,
        session: LegacyHttpSession | None,
        scope: Scope,
        receive: Receive,
        send: Send,
    ) -> None:
        body = await self._read_body(req)
        if body is None:
            await _json_error(
                None,
                ShieldError(
                    ShieldErrorCode.MESSAGE_TOO_LARGE, f"body exceeds {self.max_bytes} bytes"
                ),
                413,
            )(scope, receive, send)
            return
        try:
            msg: Any = jsonrpc.decode(body)
        except (ValueError, UnicodeDecodeError, RecursionError):
            await _raw_error(None, jsonrpc.PARSE_ERROR, "Parse error", 400)(scope, receive, send)
            return
        kind = jsonrpc.classify(msg)
        if kind == "invalid":
            await _raw_error(None, jsonrpc.INVALID_REQUEST, "Invalid Request", 400)(
                scope, receive, send
            )
            return
        if kind == "response":
            ok = session is not None and session.deliver_response(msg)
            await Response(status_code=202 if ok else 400)(scope, receive, send)
            return
        if kind == "notification":
            if session is not None and msg["method"] == "notifications/cancelled":
                session.cancel((msg.get("params") or {}).get("requestId"))
            await Response(status_code=202)(scope, receive, send)
            return

        has_json, has_sse = _accepts(req)
        new_session: LegacyHttpSession | None = None
        down: Downstream
        if session is not None:
            down = session
        elif msg["method"] == "initialize":
            if len(self.sessions) >= MAX_LEGACY_SESSIONS:
                await Response(status_code=503)(scope, receive, send)
                return
            new_session = LegacyHttpSession(self.gateway, identity)
            down = new_session
        else:
            dup = find_duplicated_routing_header(req.headers.items())
            if dup is not None:
                await _raw_error(msg["id"], -32020, f"{dup} header appears more than once", 400)(
                    scope, receive, send
                )
                return
            verdict = classify_inbound_request(msg, headers=dict(req.headers))
            if isinstance(verdict, InboundLadderRejection):
                status = ERROR_CODE_HTTP_STATUS.get(verdict.code, 400)
                await _raw_error(msg["id"], verdict.code, verdict.message, status, verdict.data)(
                    scope, receive, send
                )
                return
            if msg["method"] == "subscriptions/listen" and not has_sse:
                await Response(status_code=406)(scope, receive, send)
                return
            conversation = req.headers.get("x-mcpshield-conversation", "")[:128]
            down = HttpExchange(self.gateway, identity, f"http:{identity}:{conversation}")
        if not has_json and not has_sse:
            await Response(status_code=406)(scope, receive, send)
            return

        extra = {SESSION_HEADER: new_session.id} if new_session is not None else {}

        def on_reply(reply: JSONObject) -> None:
            if new_session is not None and "result" in reply:
                self.sessions[new_session.id] = new_session

        await self._respond(down, msg, has_sse, extra, on_reply, scope, receive, send)

    async def _respond(
        self,
        down: Downstream,
        msg: JSONObject,
        sse_ok: bool,
        extra_headers: dict[str, str],
        on_reply: Callable[[JSONObject], None],
        scope: Scope,
        receive: Receive,
        send: Send,
    ) -> None:
        """Run the request; answer with JSON, or switch to SSE once something
        must be streamed before the final response (the SDK's strategy)."""
        tx, rx = anyio.create_memory_object_stream[JSONObject](64)
        result: list[JSONObject | None] = []

        async def notify(m: JSONObject) -> None:
            if sse_ok:
                await tx.send(m)

        async def run_handler() -> None:
            async with tx:
                result.append(await self.gateway.handle_request(down, msg, notify))

        async def watch_disconnect(cancel_scope: anyio.CancelScope) -> None:
            while (await receive())["type"] != "http.disconnect":
                pass
            cancel_scope.cancel()  # closing the stream cancels the request (2026-07-28)

        headers = [(k.encode(), v.encode()) for k, v in extra_headers.items()]
        async with rx, anyio.create_task_group() as tg:
            tg.start_soon(run_handler)
            tg.start_soon(watch_disconnect, tg.cancel_scope)
            first: JSONObject | None = None
            done = False
            with anyio.move_on_after(_PING_INTERVAL_S):
                try:
                    first = await rx.receive()
                except anyio.EndOfStream:
                    done = True
            if done:
                reply = result[0] if result else None
                if reply is None:
                    await Response(status_code=202)(scope, receive, send)
                else:
                    on_reply(reply)
                    status = _status_for(reply)
                    body = jsonrpc.encode(reply)
                    await send(
                        {
                            "type": "http.response.start",
                            "status": status,
                            "headers": [(b"content-type", b"application/json"), *headers],
                        }
                    )
                    await send({"type": "http.response.body", "body": body})
            else:
                await send(
                    {
                        "type": "http.response.start",
                        "status": 200,
                        "headers": _SSE_HEADERS + headers,
                    }
                )
                pending: JSONObject | None = first
                while True:
                    body = _sse(pending) if pending is not None else b": ping\r\n\r\n"
                    await send({"type": "http.response.body", "body": body, "more_body": True})
                    pending = None
                    with anyio.move_on_after(_PING_INTERVAL_S):
                        try:
                            pending = await rx.receive()
                        except anyio.EndOfStream:
                            break
                reply = result[0] if result else None
                if reply is not None:
                    on_reply(reply)
                    await send(
                        {"type": "http.response.body", "body": _sse(reply), "more_body": False}
                    )
                else:
                    await send({"type": "http.response.body", "body": b"", "more_body": False})
            tg.cancel_scope.cancel()

    # ------------------------------------------------------------------ legacy sessions

    async def _get_stream(
        self, session: LegacyHttpSession, scope: Scope, receive: Receive, send: Send
    ) -> None:
        if session._stream is not None:
            await Response(status_code=409)(scope, receive, send)  # one stream per session
            return
        tx, rx = anyio.create_memory_object_stream[JSONObject](100)
        session._stream = tx
        await send({"type": "http.response.start", "status": 200, "headers": _SSE_HEADERS})

        async def watch_disconnect(cancel_scope: anyio.CancelScope) -> None:
            while (await receive())["type"] != "http.disconnect":
                pass
            cancel_scope.cancel()

        try:
            async with rx, anyio.create_task_group() as tg:
                tg.start_soon(watch_disconnect, tg.cancel_scope)
                while True:
                    msg: JSONObject | None = None
                    with anyio.move_on_after(_PING_INTERVAL_S):
                        msg = await rx.receive()
                    body = _sse(msg) if msg is not None else b": ping\r\n\r\n"
                    await send({"type": "http.response.body", "body": body, "more_body": True})
        finally:
            session._stream = None

    def _end_session(self, session: LegacyHttpSession) -> None:
        self.sessions.pop(session.id, None)
        session.close()
        if session._stream is not None:
            session._stream.close()

    def expire_sessions(self) -> None:
        now = time.monotonic()
        for s in list(self.sessions.values()):
            if now - s.last_seen > LEGACY_SESSION_IDLE_S and not s.inflight:
                self._end_session(s)

    # ------------------------------------------------------------------ helpers

    def _check_origin(self, req: Request) -> Response | None:
        """DNS-rebinding protection: validate Origin, and Host when bound to loopback."""
        origin = req.headers.get("origin")
        if origin is not None and origin not in self.cfg.allowed_origins:
            return Response("origin not allowed", status_code=403)
        if self.cfg.host in _LOOPBACK_HOSTS:
            host = req.headers.get("host", "")
            hostname = (
                host.rsplit(":", 1)[0] if not host.startswith("[") else host.split("]")[0] + "]"
            )
            if hostname not in _LOOPBACK_HOSTS:
                return Response("host not allowed", status_code=403)
        return None

    async def _read_body(self, req: Request) -> bytes | None:
        declared = req.headers.get("content-length")
        if declared is not None and declared.isdigit() and int(declared) > self.max_bytes:
            return None
        buf = bytearray()
        async for chunk in req.stream():
            buf += chunk
            if len(buf) > self.max_bytes:
                return None
        return bytes(buf)


def _accepts(req: Request) -> tuple[bool, bool]:
    types = [
        t.strip().split(";")[0].strip().lower() for t in req.headers.get("accept", "").split(",")
    ]
    wildcard = "*/*" in types
    has_json = wildcard or any(t in ("application/json", "application/*") for t in types)
    has_sse = wildcard or any(t in ("text/event-stream", "text/*") for t in types)
    return has_json, has_sse


def _status_for(reply: JSONObject) -> int:
    err = reply.get("error")
    if isinstance(err, dict) and isinstance(err.get("code"), int):
        code = err["code"]
        if code == ShieldErrorCode.UNAUTHENTICATED:
            return 401
        return ERROR_CODE_HTTP_STATUS.get(code, 200)
    return 200


def _json_error(
    rid: Any, exc: ShieldError, status: int, headers: dict[str, str] | None = None
) -> Response:
    return Response(
        jsonrpc.encode(jsonrpc.shield_error(rid, exc)),
        status_code=status,
        media_type="application/json",
        headers=headers,
    )


def _raw_error(rid: Any, code: int, message: str, status: int, data: Any = None) -> Response:
    return Response(
        jsonrpc.encode(jsonrpc.error(rid, code, message, data)),
        status_code=status,
        media_type="application/json",
    )


class _QuietServer(uvicorn.Server):
    """uvicorn without its own signal handling (the gateway owns signals)."""

    @contextlib.contextmanager
    def capture_signals(self) -> Generator[None, None, None]:
        yield


def bind_socket(cfg: HttpDownstream) -> socket.socket:
    """Bind the listening socket up front, so a busy port is a clean OSError
    at startup (uvicorn would otherwise call ``sys.exit``)."""
    family = socket.AF_INET6 if ":" in cfg.host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((cfg.host, cfg.port))
    except OSError:
        sock.close()
        raise
    sock.set_inheritable(True)
    return sock


async def serve_http(
    gateway: Gateway,
    cfg: HttpDownstream,
    sock: socket.socket | None = None,
    *,
    task_status: anyio.abc.TaskStatus[int] = anyio.TASK_STATUS_IGNORED,
) -> None:
    """Serve the HTTP front-end until cancelled. ``task_status`` gets the bound port."""
    frontend = HttpFrontend(gateway, cfg)
    config = uvicorn.Config(
        frontend,
        host=cfg.host,
        port=cfg.port,
        log_level="warning",
        lifespan="off",
        access_log=False,
        timeout_graceful_shutdown=2,
    )
    server = _QuietServer(config)
    sock = sock or bind_socket(cfg)
    port = sock.getsockname()[1]
    async with anyio.create_task_group() as tg:

        async def expire() -> None:
            while True:
                await anyio.sleep(60)
                frontend.expire_sessions()

        tg.start_soon(expire)
        tg.start_soon(server.serve, [sock])
        while not server.started:  # noqa: ASYNC110 - uvicorn exposes no startup event
            await anyio.sleep(0.02)
        log.info("HTTP gateway listening on http://%s:%s%s", cfg.host, port, cfg.path)
        task_status.started(port)
        try:
            await anyio.sleep_forever()
        finally:
            server.should_exit = True
            for s in list(frontend.sessions.values()):
                frontend._end_session(s)

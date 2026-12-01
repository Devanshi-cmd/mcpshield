"""Forwarded calls that can outlive a single downstream request.

A forwarded ``tools/call`` (or ``prompts/get`` / ``resources/read``) runs as an
:class:`UpstreamCall` in the client's long-lived task group and reports
*events* to whoever drives it: the final result, an error, or a
server-initiated request (sampling/elicitation) that a legacy upstream sent
while working on it.

That indirection is what makes the cross-era bridge possible: when a legacy
upstream asks a *modern* client for input, the downstream request ends with
an ``input_required`` result while the upstream call stays parked, and the
client's retry picks it up again (see :class:`Sealer` and docs/DESIGN.md).
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Literal

import anyio
from anyio.streams.memory import MemoryObjectReceiveStream, MemoryObjectSendStream

from mcpshield.errors import ShieldError
from mcpshield.proxy.jsonrpc import JSONObject
from mcpshield.proxy.upstream import UpstreamConnection, UpstreamRPCError


@dataclass
class ReplySlot:
    """Where the answer to one upstream server-initiated request goes."""

    request: JSONObject
    done: anyio.Event = field(default_factory=anyio.Event)
    response: JSONObject | None = None

    def answer(self, response: JSONObject) -> None:
        if not self.done.is_set():
            self.response = response
            self.done.set()


@dataclass
class CallEvent:
    kind: Literal["result", "rpc_error", "shield_error", "server_request"]
    result: JSONObject | None = None
    error: Exception | None = None
    slot: ReplySlot | None = None


class UpstreamCall:
    def __init__(self, conn: UpstreamConnection, method: str, params: JSONObject | None) -> None:
        self.conn = conn
        self.method = method
        self.params = params
        self.scope = anyio.CancelScope()
        self.started = time.monotonic()
        self.finished = False
        self._tx: MemoryObjectSendStream[CallEvent]
        self.events: MemoryObjectReceiveStream[CallEvent]
        self._tx, self.events = anyio.create_memory_object_stream[CallEvent](16)

    async def run(self) -> None:
        with self.scope:
            try:
                res = await self.conn.request(self.method, self.params, tag=self)
                await self._emit(CallEvent("result", result=res))
            except UpstreamRPCError as e:
                await self._emit(CallEvent("rpc_error", error=e))
            except ShieldError as e:
                await self._emit(CallEvent("shield_error", error=e))
        self.finished = True
        self._tx.close()

    async def _emit(self, ev: CallEvent) -> None:
        with contextlib.suppress(anyio.ClosedResourceError, anyio.BrokenResourceError):
            await self._tx.send(ev)

    async def server_request(self, msg: JSONObject, timeout_s: float) -> JSONObject | None:
        """Hand a server-initiated request to whoever drives this call; wait for the answer."""
        slot = ReplySlot(msg)
        await self._emit(CallEvent("server_request", slot=slot))
        with anyio.move_on_after(timeout_s):
            await slot.done.wait()
        return slot.response

    def cancel(self) -> None:
        self.scope.cancel()
        self.finished = True


@dataclass
class Parked:
    """A call waiting for a modern client's MRTR retry."""

    call: UpstreamCall
    slot: ReplySlot
    identity: str
    upstream: str
    binding: str  # digest of method + target + arguments
    expires: float


# --------------------------------------------------------------------------- sealing

_PREFIX = "mcpshield.v1."


def call_binding(method: str, params: JSONObject | None) -> str:
    """Digest of what a retry must repeat exactly (target and arguments).

    MRTR retries resend the original request plus ``inputResponses`` and
    ``requestState``; those and ``_meta`` are excluded.
    """
    p = {
        k: v
        for k, v in (params or {}).items()
        if k not in ("_meta", "inputResponses", "requestState")
    }
    canon = json.dumps([method, p], sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canon.encode()).hexdigest()


class Sealer:
    """Integrity-protects the ``requestState`` the gateway hands to clients.

    The state holds no secrets (just a random parked-call id plus bindings),
    so it needs integrity, not confidentiality: HMAC-SHA256 with a per-process
    random key. Spec: ``requestState`` is attacker-controlled input and must be
    integrity-protected by whoever issues it.
    """

    def __init__(self, key: bytes | None = None) -> None:
        self._key = key or secrets.token_bytes(32)

    def seal(self, payload: dict[str, Any]) -> str:
        body = _b64(json.dumps(payload, separators=(",", ":")).encode())
        return f"{_PREFIX}{body}.{self._mac(body)}"

    def unseal(self, token: Any) -> dict[str, Any] | None:
        if not isinstance(token, str) or not token.startswith(_PREFIX) or len(token) > 4096:
            return None
        body, _, mac = token[len(_PREFIX) :].partition(".")
        if not hmac.compare_digest(mac, self._mac(body)):
            return None
        try:
            payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        except ValueError:
            return None
        if not isinstance(payload, dict) or payload.get("exp", 0) < time.time():
            return None
        return payload

    @staticmethod
    def is_ours(token: Any) -> bool:
        return isinstance(token, str) and token.startswith(_PREFIX)

    def _mac(self, body: str) -> str:
        return _b64(hmac.new(self._key, body.encode(), hashlib.sha256).digest())


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")

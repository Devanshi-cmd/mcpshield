"""Per-request context passed through the gateway pipeline."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from mcpshield.proxy.jsonrpc import JSONObject, RequestId
from mcpshield.proxy.protocol import Era

if TYPE_CHECKING:
    from mcpshield.proxy.client_upstreams import ClientUpstreams
    from mcpshield.proxy.downstream import Downstream

Notify = Callable[[JSONObject], Awaitable[None]]


@dataclass(eq=False)
class RequestContext:
    """Everything later pipeline stages need to know about one request."""

    identity: str
    era: Era
    protocol_version: str
    client_capabilities: JSONObject
    request_id: RequestId
    method: str
    downstream: Downstream
    upstreams: ClientUpstreams
    #: Sends a request-scoped notification (progress) on this request's stream.
    notify: Notify
    #: Key used by behaviour detectors to link calls of one conversation.
    conversation: str
    transport: str = "stdio"
    #: Set by the router: which upstream item this request targets.
    target: dict[str, Any] | None = None
    extra: dict[str, Any] = field(default_factory=dict)

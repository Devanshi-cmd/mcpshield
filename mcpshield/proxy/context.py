"""Per-request context passed through the gateway pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from mcpshield.proxy.jsonrpc import JSONObject, RequestId
from mcpshield.proxy.protocol import Era


@dataclass
class RequestContext:
    """Everything later pipeline stages need to know about one request."""

    identity: str
    era: Era
    protocol_version: str
    client_capabilities: JSONObject
    request_id: RequestId
    method: str
    extra: dict[str, Any] = field(default_factory=dict)

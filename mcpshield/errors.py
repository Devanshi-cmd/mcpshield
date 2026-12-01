"""Gateway-specific JSON-RPC error codes.

The MCP spec (2026-07-28) reserves ``-32020..-32099`` for itself and asks new
implementations not to use the legacy ``-32000..-32019`` block, and to allocate
application codes *outside* ``-32768..-32000`` altogether. MCPShield therefore
uses ``-31000..-31099``. Every error carries a machine-readable ``data`` object
so clients (and the dashboard) can show *why* a call was stopped.
"""

from __future__ import annotations

from enum import IntEnum
from typing import Any


class ShieldErrorCode(IntEnum):
    """Error codes emitted by MCPShield itself (never by upstream servers)."""

    UNAUTHENTICATED = -31000
    POLICY_DENIED = -31001
    APPROVAL_DENIED = -31002
    APPROVAL_TIMEOUT = -31003
    THREAT_BLOCKED = -31004
    RATE_LIMITED = -31005
    TOOL_QUARANTINED = -31006
    UNKNOWN_TOOL = -31007
    UPSTREAM_UNAVAILABLE = -31010
    UPSTREAM_TIMEOUT = -31011
    UPSTREAM_ERROR = -31012
    MESSAGE_TOO_LARGE = -31020
    INTERNAL_FAIL_CLOSED = -31099


class ShieldError(Exception):
    """An error the gateway turns into a JSON-RPC error response for the client.

    ``reason`` is safe to show to the client/model. ``data`` must never contain
    secrets: it is returned to the client and written to the audit log.
    """

    def __init__(
        self,
        code: ShieldErrorCode,
        reason: str,
        *,
        rule_id: str | None = None,
        data: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason
        self.rule_id = rule_id
        self.data = dict(data or {})

    def to_jsonrpc_error(self) -> dict[str, Any]:
        """Return the ``error`` member of a JSON-RPC error response."""
        data: dict[str, Any] = {"gateway": "mcpshield", "kind": self.code.name.lower()}
        if self.rule_id is not None:
            data["ruleId"] = self.rule_id
        data.update(self.data)
        return {"code": int(self.code), "message": f"MCPShield: {self.reason}", "data": data}

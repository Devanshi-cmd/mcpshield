"""Raw JSON-RPC 2.0 helpers.

Why raw dicts instead of the SDK's typed models: the SDK's wire models use
pydantic's default ``extra="ignore"``, so a typed round-trip silently *drops*
fields it doesn't know (vendor ``_meta``, new spec fields, extension data).
A security proxy must forward exactly what it inspected, so the gateway's
routing layer works on raw JSON objects and only uses typed models to *read*.
"""

from __future__ import annotations

import json
from typing import Any, Literal

from mcpshield.errors import ShieldError

type JSONObject = dict[str, Any]
type RequestId = str | int

# Standard JSON-RPC / MCP codes we emit ourselves.
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
UNSUPPORTED_PROTOCOL_VERSION = -32022  # MCP 2026-07-28

MessageKind = Literal["request", "notification", "response", "invalid"]


class JsonRpcError(Exception):
    """An error to send to the peer exactly as given (a JSON-RPC error object)."""

    def __init__(self, error: JSONObject) -> None:
        super().__init__(str(error.get("message", "error")))
        self.error = error

    @classmethod
    def of(cls, code: int, message: str, data: Any = None) -> JsonRpcError:
        err: JSONObject = {"code": code, "message": message}
        if data is not None:
            err["data"] = data
        return cls(err)


class MessageTooLarge(Exception):
    """A single framed message exceeded the configured size limit."""

    def __init__(self, size: int, limit: int) -> None:
        super().__init__(f"message of at least {size} bytes exceeds limit of {limit} bytes")
        self.size = size
        self.limit = limit


def classify(msg: Any) -> MessageKind:
    """Classify a decoded JSON value as a JSON-RPC message kind."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return "invalid"
    has_id = "id" in msg
    if "method" in msg:
        if not isinstance(msg["method"], str):
            return "invalid"
        if "params" in msg and not isinstance(msg["params"], dict):
            return "invalid"
        if not has_id:
            return "notification"
        # MCP: ids are strings or integers, never null (and bool is not an int here).
        rid = msg["id"]
        if isinstance(rid, bool) or not isinstance(rid, str | int):
            return "invalid"
        return "request"
    if has_id and ("result" in msg) != ("error" in msg):
        return "response"
    return "invalid"


def decode(line: bytes | str) -> Any:
    """Decode one framed message. Raises ``ValueError`` on bad JSON.

    ``json.loads`` already rejects invalid UTF-8 surrogates in strict mode; we
    additionally refuse ``NaN``/``Infinity`` which are not valid JSON.
    """

    def _reject_constant(name: str) -> Any:
        raise ValueError(f"invalid JSON constant {name}")

    return json.loads(line, parse_constant=_reject_constant)


def encode(msg: JSONObject) -> bytes:
    """Encode a message as one newline-terminated line (no embedded newlines)."""
    # ensure_ascii=False keeps payloads byte-identical for non-ASCII text;
    # json.dumps never emits raw newlines inside strings.
    return (json.dumps(msg, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")


def request(rid: RequestId, method: str, params: JSONObject | None = None) -> JSONObject:
    msg: JSONObject = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        msg["params"] = params
    return msg


def notification(method: str, params: JSONObject | None = None) -> JSONObject:
    msg: JSONObject = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        msg["params"] = params
    return msg


def result(rid: RequestId, value: JSONObject) -> JSONObject:
    return {"jsonrpc": "2.0", "id": rid, "result": value}


def error(rid: RequestId | None, code: int, message: str, data: Any = None) -> JSONObject:
    err: JSONObject = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    msg: JSONObject = {"jsonrpc": "2.0", "error": err}
    if rid is not None:
        msg["id"] = rid
    return msg


def shield_error(rid: RequestId | None, exc: ShieldError) -> JSONObject:
    msg: JSONObject = {"jsonrpc": "2.0", "error": exc.to_jsonrpc_error()}
    if rid is not None:
        msg["id"] = rid
    return msg

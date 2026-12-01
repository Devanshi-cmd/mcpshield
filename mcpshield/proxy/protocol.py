"""Protocol-era helpers: per-request ``_meta`` handling and result normalisation.

MCP ``2026-07-28`` ("modern") carries the protocol version, client
capabilities and client info in every request's ``_meta``; earlier
("legacy") revisions negotiate them once with ``initialize``. The gateway
terminates the protocol on both sides, so when a request crosses it the
*downstream* protocol fields are removed and the *upstream* connection's own
fields are added. Everything else in the message is forwarded untouched.
"""

from __future__ import annotations

import copy
from typing import Any, Literal

from mcpshield import LEGACY_PROTOCOL_VERSIONS, MODERN_PROTOCOL_VERSIONS, __version__
from mcpshield.proxy.jsonrpc import JSONObject

Era = Literal["modern", "legacy"]

PROTOCOL_VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
CLIENT_CAPABILITIES_KEY = "io.modelcontextprotocol/clientCapabilities"
CLIENT_INFO_KEY = "io.modelcontextprotocol/clientInfo"
SERVER_INFO_KEY = "io.modelcontextprotocol/serverInfo"
LOG_LEVEL_KEY = "io.modelcontextprotocol/logLevel"
SUBSCRIPTION_ID_KEY = "io.modelcontextprotocol/subscriptionId"

#: Per-hop protocol fields: they describe one connection, never the payload.
PER_HOP_META_KEYS = frozenset(
    {PROTOCOL_VERSION_KEY, CLIENT_CAPABILITIES_KEY, CLIENT_INFO_KEY, LOG_LEVEL_KEY}
)

#: Methods whose results are cacheable lists in 2026-07-28 (require ttlMs/cacheScope).
CACHEABLE_METHODS = frozenset(
    {
        "server/discover",
        "tools/list",
        "prompts/list",
        "resources/list",
        "resources/read",
        "resources/templates/list",
    }
)

GATEWAY_INFO: JSONObject = {
    "name": "mcpshield",
    "title": "MCPShield gateway",
    "version": __version__,
}

SUPPORTED_VERSIONS: tuple[str, ...] = MODERN_PROTOCOL_VERSIONS + LEGACY_PROTOCOL_VERSIONS


def era_of_version(version: str) -> Era | None:
    if version in MODERN_PROTOCOL_VERSIONS:
        return "modern"
    if version in LEGACY_PROTOCOL_VERSIONS:
        return "legacy"
    return None


def request_meta(params: JSONObject | None) -> JSONObject:
    if not params:
        return {}
    meta = params.get("_meta")
    return meta if isinstance(meta, dict) else {}


def requested_version(params: JSONObject | None) -> str | None:
    v = request_meta(params).get(PROTOCOL_VERSION_KEY)
    return v if isinstance(v, str) else None


def for_upstream(
    params: JSONObject | None,
    *,
    upstream_era: Era,
    upstream_version: str,
    client_capabilities: JSONObject,
) -> JSONObject | None:
    """Rewrite a downstream request's params for an upstream connection.

    Deep-copies so the caller's (already inspected/audited) object is never
    mutated by later stages.
    """
    out = copy.deepcopy(params) if params is not None else None
    meta = request_meta(out)
    cleaned = {k: v for k, v in meta.items() if k not in PER_HOP_META_KEYS}
    if upstream_era == "modern":
        cleaned[PROTOCOL_VERSION_KEY] = upstream_version
        cleaned[CLIENT_CAPABILITIES_KEY] = client_capabilities
        cleaned[CLIENT_INFO_KEY] = GATEWAY_INFO
    if out is None:
        if not cleaned:
            return None
        out = {}
    if cleaned:
        out["_meta"] = cleaned
    else:
        out.pop("_meta", None)
    return out


def for_downstream(result: JSONObject, *, method: str, downstream_era: Era) -> JSONObject:
    """Normalise an upstream result for the downstream client's era (in place)."""
    if downstream_era == "modern":
        result.setdefault("resultType", "complete")
        if method in CACHEABLE_METHODS:
            # Results may vary per client identity (policy filtering), and the
            # gateway may quarantine a tool at any time: never let shared
            # caches keep them, and ask clients to re-fetch.
            result["cacheScope"] = "private"
            result["ttlMs"] = 0
        meta = result.get("_meta")
        if not isinstance(meta, dict):
            meta = {}
        meta[SERVER_INFO_KEY] = GATEWAY_INFO
        result["_meta"] = meta
    else:
        # Legacy clients don't know these fields; drop the protocol-level ones.
        if result.get("resultType") == "complete":
            del result["resultType"]
        for key in ("ttlMs", "cacheScope"):
            result.pop(key, None)
        meta = result.get("_meta")
        if isinstance(meta, dict):
            meta.pop(SERVER_INFO_KEY, None)
            if not meta:
                del result["_meta"]
    return result


#: Sub-capabilities the gateway can actually deliver. ``listChanged`` and
#: ``subscribe`` need the gateway's own ``subscriptions/listen`` (M3), so they
#: are not advertised yet: advertising them makes modern clients open a listen
#: stream we can't serve.
GATEWAY_SUB_CAPABILITIES: frozenset[str] = frozenset()


def merge_capabilities(caps: list[JSONObject]) -> JSONObject:
    """Union of upstream server capabilities that the gateway can proxy."""
    out: JSONObject = {}
    for c in caps:
        for feature in ("tools", "prompts", "resources", "completions"):
            if feature in c:
                merged: dict[str, Any] = out.setdefault(feature, {})
                if isinstance(c[feature], dict):
                    for k, v in c[feature].items():
                        if k in GATEWAY_SUB_CAPABILITIES and v is True:
                            merged[k] = True
    return out

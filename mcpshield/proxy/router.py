"""Aggregation, namespacing and routing of client requests to upstreams.

* List methods fan out to every upstream of the client, collect all pages,
  drop invalid items and merge them into one deterministic, namespaced list.
* ``tools/call`` / ``prompts/get`` / ``resources/read`` / ``completion/complete``
  are routed to exactly one upstream, with the namespace prefix removed.
* Calls run as :class:`UpstreamCall` so server-initiated input requests can be
  bridged between protocol eras (table in docs/DESIGN.md):

  ======================  ==================  =====================================
  upstream asks via        client era          gateway does
  ======================  ==================  =====================================
  MRTR (modern upstream)   modern              relay ``input_required`` unchanged
  MRTR (modern upstream)   legacy              send real requests to the client, retry upstream
  server request (legacy)  legacy              forward the request to the client
  server request (legacy)  modern              park the call, return sealed ``input_required``
  ======================  ==================  =====================================
"""

from __future__ import annotations

import copy
import logging
import secrets
import time
from typing import Any

import anyio

from mcpshield.errors import ShieldError, ShieldErrorCode
from mcpshield.proxy import jsonrpc
from mcpshield.proxy.calls import CallEvent, Parked, Sealer, UpstreamCall, call_binding
from mcpshield.proxy.catalog import (
    LIST_METHODS,
    METHOD_KIND,
    Kind,
    gateway_uri,
    namespaced,
    parse_gateway_uri,
    split_namespaced,
    template_regex,
    valid_named,
    valid_tool,
)
from mcpshield.proxy.client_upstreams import BRIDGEABLE_CAPABILITIES, ClientUpstreams, bridgeable
from mcpshield.proxy.context import RequestContext
from mcpshield.proxy.hooks import Hooks
from mcpshield.proxy.jsonrpc import JSONObject, JsonRpcError
from mcpshield.proxy.protocol import for_downstream, for_upstream, request_meta
from mcpshield.proxy.upstream import UpstreamConnection

log = logging.getLogger(__name__)

#: Server→client request method -> client capability it needs.
CAPABILITY_FOR = {
    "elicitation/create": "elicitation",
    "sampling/createMessage": "sampling",
    "roots/list": "roots",
}
#: Key of the single input request the gateway issues when bridging.
BRIDGE_INPUT_KEY = "mcpshield-input"
MAX_INPUT_ROUNDS = 8

CALL_METHODS = frozenset({"tools/call", "prompts/get", "resources/read"})


class Router:
    def __init__(self, sealer: Sealer, hooks: Hooks) -> None:
        self.sealer = sealer
        self.hooks = hooks

    async def forward(self, ctx: RequestContext, params: JSONObject | None) -> JSONObject:
        method = ctx.method
        if method in METHOD_KIND:
            return await self._aggregate(ctx, METHOD_KIND[method], params)
        if method == "tools/call":
            upstream, p = await self._resolve_named(ctx, params, "tools")
            return await self._call(ctx, upstream, p)
        if method == "prompts/get":
            upstream, p = await self._resolve_named(ctx, params, "prompts")
            return await self._call(ctx, upstream, p)
        if method == "resources/read":
            uri = (params or {}).get("uri")
            if not isinstance(uri, str):
                raise JsonRpcError.of(jsonrpc.INVALID_PARAMS, "params.uri must be a string")
            upstream, original = await self._resolve_resource(ctx, uri)
            p = copy.deepcopy(params or {})
            p["uri"] = original
            res = await self._call(ctx, upstream, p)
            if original != uri:  # keep the client's (namespaced) URI on returned contents
                for c in res.get("contents") or []:
                    if isinstance(c, dict) and c.get("uri") == original:
                        c["uri"] = uri
            return res
        if method == "completion/complete":
            return await self._complete(ctx, params)
        raise JsonRpcError.of(jsonrpc.METHOD_NOT_FOUND, f"Method not found: {method}")

    # ------------------------------------------------------------------ lists

    async def _aggregate(
        self, ctx: RequestContext, kind: Kind, params: JSONObject | None
    ) -> JSONObject:
        if params and params.get("cursor") is not None:
            # The gateway always returns complete lists, so it never issues cursors.
            raise JsonRpcError.of(jsonrpc.INVALID_PARAMS, "invalid cursor")
        ups = ctx.upstreams
        per_upstream: dict[str, list[JSONObject]] = {}

        async def one(name: str) -> None:
            try:
                per_upstream[name] = await ups.fetch_list(name, kind, refresh=True)
            except (ShieldError, JsonRpcError) as e:
                log.warning("client %s: %s from %s unavailable: %s", ctx.identity, kind, name, e)

        async with anyio.create_task_group() as tg:
            for name in ups.names:
                tg.start_soon(one, name)

        merged: list[JSONObject] = []
        if kind in ("tools", "prompts"):
            check = valid_tool if kind == "tools" else valid_named
            valid: dict[str, list[JSONObject]] = {}
            for name in sorted(per_upstream):
                valid[name] = []
                for item in per_upstream[name]:
                    reason = check(name, item)
                    if reason:
                        log.warning("dropping %s from upstream %s: %s", kind[:-1], name, reason)
                        continue
                    valid[name].append(item)
            reviewed = await self.hooks.review_lists(ctx, kind, valid)
            for name in sorted(reviewed):
                kept = await self.hooks.filter_list(ctx, kind, name, reviewed[name])
                for item in sorted(kept, key=lambda i: str(i["name"])):
                    out = copy.deepcopy(item)
                    out["name"] = namespaced(name, item["name"])
                    merged.append(out)
        elif kind == "resources":
            owners: dict[str, int] = {}
            for items in per_upstream.values():
                for uri in {str(r["uri"]) for r in items if isinstance(r.get("uri"), str)}:
                    owners[uri] = owners.get(uri, 0) + 1
            for name in sorted(per_upstream):
                kept = await self.hooks.filter_list(ctx, kind, name, per_upstream[name])
                for item in kept:
                    raw_uri = item.get("uri")
                    if not isinstance(raw_uri, str):
                        continue
                    out = copy.deepcopy(item)
                    if owners.get(raw_uri, 0) > 1:
                        out["uri"] = gateway_uri(name, raw_uri)
                    merged.append(out)
        else:  # resource templates: routed by matching, kept as-is
            for name in sorted(per_upstream):
                kept = await self.hooks.filter_list(ctx, kind, name, per_upstream[name])
                merged.extend(
                    copy.deepcopy(t) for t in kept if isinstance(t.get("uriTemplate"), str)
                )
        key = LIST_METHODS[kind][1]
        return for_downstream({key: merged}, method=ctx.method, downstream_era=ctx.era)

    # ------------------------------------------------------------------ routing

    async def _resolve_named(
        self, ctx: RequestContext, params: JSONObject | None, kind: Kind
    ) -> tuple[str, JSONObject]:
        full = (params or {}).get("name")
        if not isinstance(full, str):
            raise JsonRpcError.of(jsonrpc.INVALID_PARAMS, "params.name must be a string")
        parts = split_namespaced(full)
        what = "tool" if kind == "tools" else "prompt"
        if parts is None or not ctx.upstreams.has(parts[0]):
            raise ShieldError(ShieldErrorCode.UNKNOWN_TOOL, f"unknown {what} '{full[:200]}'")
        upstream, name = parts
        # Only what the client could have seen in a list may be called: this
        # is what makes dropped/hidden (and later quarantined) items uncallable.
        item = await self._find(ctx.upstreams, upstream, kind, name)
        check = valid_tool if kind == "tools" else valid_named
        if item is None or check(upstream, item) is not None:
            raise ShieldError(ShieldErrorCode.UNKNOWN_TOOL, f"unknown {what} '{full[:200]}'")
        # Items hidden from this client's lists are rejected by the hooks'
        # before_call (with the deciding rule's reason), not reported as unknown.
        p = copy.deepcopy(params or {})
        p["name"] = name
        ctx.target = {"upstream": upstream, "kind": kind, "name": name, "definition": item}
        return upstream, p

    async def _find(
        self, ups: ClientUpstreams, upstream: str, kind: Kind, name: str
    ) -> JSONObject | None:
        for refresh in (False, True):
            items = await ups.fetch_list(upstream, kind, refresh=refresh)
            for item in items:
                if item.get("name") == name:
                    return item
        return None

    async def _resolve_resource(self, ctx: RequestContext, uri: str) -> tuple[str, str]:
        ups = ctx.upstreams
        gw = parse_gateway_uri(uri)
        if gw is not None:
            if not ups.has(gw[0]):
                raise JsonRpcError.of(jsonrpc.INVALID_PARAMS, "Resource not found", {"uri": uri})
            ctx.target = {"upstream": gw[0], "kind": "resources", "name": gw[1]}
            return gw
        for refresh in (False, True):
            exact: list[str] = []
            by_template: list[str] = []
            for name in ups.names:
                try:
                    resources = await ups.fetch_list(name, "resources", refresh=refresh)
                    templates = await ups.fetch_list(name, "resourceTemplates", refresh=refresh)
                except (ShieldError, JsonRpcError):
                    continue
                if any(r.get("uri") == uri for r in resources):
                    exact.append(name)
                elif any(
                    isinstance(t.get("uriTemplate"), str)
                    and template_regex(t["uriTemplate"]).match(uri)
                    for t in templates
                ):
                    by_template.append(name)
            candidates = exact or by_template
            if len(candidates) == 1:
                ctx.target = {"upstream": candidates[0], "kind": "resources", "name": uri}
                return candidates[0], uri
            if len(candidates) > 1:
                raise JsonRpcError.of(
                    jsonrpc.INVALID_PARAMS,
                    "ambiguous resource URI (offered by several upstreams); use the "
                    "mcpshield:// URI from resources/list",
                    {"uri": uri, "upstreams": candidates},
                )
        raise JsonRpcError.of(jsonrpc.INVALID_PARAMS, "Resource not found", {"uri": uri})

    async def _complete(self, ctx: RequestContext, params: JSONObject | None) -> JSONObject:
        p = copy.deepcopy(params or {})
        ref = p.get("ref")
        if not isinstance(ref, dict):
            raise JsonRpcError.of(jsonrpc.INVALID_PARAMS, "params.ref must be an object")
        if ref.get("type") == "ref/prompt":
            upstream, inner = await self._resolve_named(ctx, {"name": ref.get("name")}, "prompts")
            ref["name"] = inner["name"]
        elif ref.get("type") == "ref/resource" and isinstance(ref.get("uri"), str):
            upstream = await self._template_owner(ctx, ref["uri"])
        else:
            raise JsonRpcError.of(jsonrpc.INVALID_PARAMS, "unsupported completion ref")
        conn = await ctx.upstreams.get(upstream)
        res = await ctx.upstreams.request(conn, "completion/complete", p, ctx.client_capabilities)
        return for_downstream(res, method=ctx.method, downstream_era=ctx.era)

    async def _template_owner(self, ctx: RequestContext, template: str) -> str:
        owners = []
        for name in ctx.upstreams.names:
            try:
                templates = await ctx.upstreams.fetch_list(name, "resourceTemplates")
            except (ShieldError, JsonRpcError):
                continue
            if any(t.get("uriTemplate") == template for t in templates):
                owners.append(name)
        if len(owners) != 1:
            raise JsonRpcError.of(jsonrpc.INVALID_PARAMS, "Resource template not found")
        return owners[0]

    # ------------------------------------------------------------------ calls

    async def _call(self, ctx: RequestContext, upstream: str, params: JSONObject) -> JSONObject:
        ups = ctx.upstreams
        conn = await ups.get(upstream)
        params = await self.hooks.before_call(ctx, upstream, params)
        if conn.era == "legacy" and Sealer.is_ours(params.get("requestState")):
            res = await self._resume(ctx, upstream, params)
        else:
            res = await self._start(ctx, conn, params)
        res = await self.hooks.after_call(ctx, upstream, params, res)
        return for_downstream(res, method=ctx.method, downstream_era=ctx.era)

    async def _start(
        self, ctx: RequestContext, conn: UpstreamConnection, params: JSONObject
    ) -> JSONObject:
        ups = ctx.upstreams
        up = for_upstream(
            params,
            upstream_era=conn.era,
            upstream_version=conn.protocol_version,
            client_capabilities=bridgeable(ctx.client_capabilities),
        )
        assert up is not None
        gw_token: str | None = None
        meta = request_meta(up)
        token = meta.get("progressToken")
        if isinstance(token, str | int) and not isinstance(token, bool):
            gw_token = ups.register_progress(token, ctx.notify)
            meta["progressToken"] = gw_token
        try:
            call = ups.start_call(conn, ctx.method, up)
            res = await self._drive(ctx, conn.name, params, call)
            if res.get("resultType") == "input_required" and ctx.era == "legacy":
                res = await self._mrtr_to_legacy(ctx, conn.name, params, res)
            return res
        finally:
            if gw_token is not None:
                ups.unregister_progress(gw_token)

    async def _drive(
        self, ctx: RequestContext, upstream: str, params: JSONObject, call: UpstreamCall
    ) -> JSONObject:
        """Wait for a call's outcome, handling server requests that arrive meanwhile."""
        parked = False
        try:
            while True:
                try:
                    ev: CallEvent = await call.events.receive()
                except anyio.EndOfStream:
                    raise ShieldError(
                        ShieldErrorCode.UPSTREAM_UNAVAILABLE,
                        f"upstream '{upstream}' call ended without a result",
                    ) from None
                if ev.kind == "result":
                    assert ev.result is not None
                    ctx.upstreams.record_success(upstream)
                    return ev.result
                if ev.kind in ("rpc_error", "shield_error"):
                    assert ev.error is not None
                    raise ev.error
                assert ev.slot is not None
                outcome = await self._server_request(ctx, upstream, params, call, ev)
                if outcome is not None:
                    parked = True
                    return outcome
        finally:
            if not parked:
                call.cancel()

    async def _server_request(
        self,
        ctx: RequestContext,
        upstream: str,
        params: JSONObject,
        call: UpstreamCall,
        ev: CallEvent,
    ) -> JSONObject | None:
        """Handle one legacy server→client request. Returns an ``input_required``
        result if the call had to be parked for a modern client."""
        assert ev.slot is not None
        slot = ev.slot
        req = slot.request
        method = str(req.get("method"))
        cap = CAPABILITY_FOR.get(method)
        req_params = req.get("params") if isinstance(req.get("params"), dict) else None
        if cap is None or cap not in BRIDGEABLE_CAPABILITIES or cap not in ctx.client_capabilities:
            slot.answer(
                jsonrpc.error(
                    req["id"],
                    jsonrpc.METHOD_NOT_FOUND,
                    f"MCPShield: client does not support {method}",
                )
            )
            return None
        req_params = await self.hooks.before_input_request(ctx, upstream, method, req_params)
        if ctx.era == "legacy":
            try:
                result = await ctx.downstream.client_request(method, req_params, ctx.notify)
                slot.answer(jsonrpc.result(req["id"], result))
            except JsonRpcError as e:
                slot.answer({"jsonrpc": "2.0", "id": req["id"], "error": e.error})
            return None
        # Modern client: it can't receive requests, so park and ask via MRTR.
        pid = secrets.token_urlsafe(16)
        ttl = ctx.upstreams.config.limits.parked_call_ttl_s
        ctx.upstreams.parked[pid] = Parked(
            call=call,
            slot=slot,
            identity=ctx.identity,
            upstream=upstream,
            binding=call_binding(ctx.method, params),
            expires=time.monotonic() + ttl,
        )
        state = self.sealer.seal(
            {
                "p": pid,
                "i": ctx.identity,
                "u": upstream,
                "b": call_binding(ctx.method, params),
                "exp": time.time() + ttl,
            }
        )
        input_request: JSONObject = {"method": method}
        if req_params is not None:
            input_request["params"] = req_params
        return {
            "resultType": "input_required",
            "inputRequests": {BRIDGE_INPUT_KEY: input_request},
            "requestState": state,
        }

    async def _resume(self, ctx: RequestContext, upstream: str, params: JSONObject) -> JSONObject:
        """A modern client's MRTR retry of a call the gateway parked."""
        state = self.sealer.unseal(params.get("requestState"))
        ups = ctx.upstreams
        if (
            state is None
            or state.get("i") != ctx.identity
            or state.get("u") != upstream
            or state.get("b") != call_binding(ctx.method, params)
        ):
            raise JsonRpcError.of(jsonrpc.INVALID_PARAMS, "invalid or expired requestState")
        parked = ups.parked.pop(str(state.get("p")), None)
        if parked is None or parked.call.finished:
            raise JsonRpcError.of(
                jsonrpc.INVALID_PARAMS, "the request this requestState belongs to has expired"
            )
        responses = params.get("inputResponses")
        answer = responses.get(BRIDGE_INPUT_KEY) if isinstance(responses, dict) else None
        req = parked.slot.request
        if isinstance(answer, dict):
            parked.slot.answer(jsonrpc.result(req["id"], answer))
        else:
            parked.slot.answer(jsonrpc.error(req["id"], -32603, "client provided no input"))
        return await self._drive(ctx, upstream, params, parked.call)

    async def _mrtr_to_legacy(
        self, ctx: RequestContext, upstream: str, params: JSONObject, res: JSONObject
    ) -> JSONObject:
        """Modern upstream asked for input via MRTR; the client is legacy, so ask
        it with real requests and retry upstream on its behalf."""
        ups = ctx.upstreams
        for _ in range(MAX_INPUT_ROUNDS):
            if res.get("resultType") != "input_required":
                return res
            requests = res.get("inputRequests")
            if not isinstance(requests, dict) or not requests:
                raise ShieldError(
                    ShieldErrorCode.UPSTREAM_ERROR,
                    f"upstream '{upstream}' sent a malformed input request",
                )
            responses: dict[str, Any] = {}
            for key, r in requests.items():
                method = r.get("method") if isinstance(r, dict) else None
                cap = CAPABILITY_FOR.get(str(method))
                if (
                    cap is None
                    or cap not in BRIDGEABLE_CAPABILITIES
                    or cap not in ctx.client_capabilities
                ):
                    raise ShieldError(
                        ShieldErrorCode.UPSTREAM_ERROR,
                        f"upstream '{upstream}' needs {method}, which this client does not support",
                    )
                assert isinstance(r, dict)
                rp = r.get("params") if isinstance(r.get("params"), dict) else None
                rp = await self.hooks.before_input_request(ctx, upstream, str(method), rp)
                try:
                    responses[key] = await ctx.downstream.client_request(
                        str(method), rp, ctx.notify
                    )
                except JsonRpcError as e:
                    raise ShieldError(
                        ShieldErrorCode.UPSTREAM_ERROR, f"client failed {method}: {e}"
                    ) from None
            retry = copy.deepcopy(params)
            retry["inputResponses"] = responses
            if "requestState" in res:
                retry["requestState"] = res["requestState"]
            else:
                retry.pop("requestState", None)
            conn = await ups.get(upstream)
            res = await ups.request(conn, ctx.method, retry, ctx.client_capabilities)
        raise ShieldError(
            ShieldErrorCode.UPSTREAM_ERROR, f"upstream '{upstream}' asked for input too many times"
        )

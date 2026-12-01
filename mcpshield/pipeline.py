"""The security pipeline: what runs around every routed request.

M4: policy (allow / deny / require_approval / redact) and list filtering.
Later milestones add detectors (M5) and audit + rate limits (M7) here.

Fail-closed rule: any unexpected exception while deciding becomes a denial
(``INTERNAL_FAIL_CLOSED``), never an allow.
"""

from __future__ import annotations

import logging
import re
import time
from typing import Any

import anyio

from mcpshield.config import ShieldConfig
from mcpshield.errors import ShieldError, ShieldErrorCode
from mcpshield.policy.engine import Decision, PolicyHolder, PolicyRequest, evaluate, visible
from mcpshield.proxy.catalog import Kind, namespaced
from mcpshield.proxy.context import RequestContext
from mcpshield.proxy.hooks import Hooks
from mcpshield.proxy.jsonrpc import JSONObject
from mcpshield.redact import mask_patterns, scrub_keys
from mcpshield.store import StateStore

log = logging.getLogger(__name__)

_KIND_METHOD: dict[str, str] = {
    "tools": "tools/call",
    "prompts": "prompts/get",
    "resources": "resources/read",
}
APPROVAL_POLL_S = 0.25


def policy_target(method: str, upstream: str, name: str) -> str:
    """What policy globs match: namespaced tool/prompt names, raw resource URIs."""
    return name if method == "resources/read" else namespaced(upstream, name)


class Pipeline(Hooks):
    def __init__(self, config: ShieldConfig, *, policy: PolicyHolder, store: StateStore) -> None:
        self.config = config
        self.policy = policy
        self.store = store
        #: Woken by an in-process approver (the dashboard) for an instant decision.
        self._approval_events: dict[str, anyio.Event] = {}

    @classmethod
    def from_config(cls, config: ShieldConfig) -> Pipeline:
        return cls(
            config,
            policy=PolicyHolder(config.policy.file),
            store=StateStore(config.state.db_path),
        )

    async def background(self) -> None:
        if self.config.policy.hot_reload and self.policy.path is not None:
            await self.policy.watch()

    # ------------------------------------------------------------------ lists

    async def filter_list(
        self, ctx: RequestContext, kind: Kind, upstream: str, items: list[JSONObject]
    ) -> list[JSONObject]:
        method = _KIND_METHOD.get(kind)
        if method is None:
            return items  # resource templates: reads through them are still checked
        policy = self.policy.policy
        key = "uri" if kind == "resources" else "name"
        out = []
        for item in items:
            name = item.get(key)
            if not isinstance(name, str):
                continue
            try:
                ok = visible(
                    policy, ctx.identity, method, upstream, policy_target(method, upstream, name)
                )
            except Exception:
                log.exception("policy visibility check failed; hiding item")
                ok = False
            if ok:
                out.append(item)
        return out

    # ------------------------------------------------------------------ calls

    async def before_call(
        self, ctx: RequestContext, upstream: str, params: JSONObject
    ) -> JSONObject:
        target = ctx.target or {}
        name = str(target.get("name") or params.get("name") or params.get("uri") or "")
        args = params.get("arguments")
        req = PolicyRequest(
            identity=ctx.identity,
            method=ctx.method,
            upstream=upstream,
            target=policy_target(ctx.method, upstream, name),
            arguments=args if isinstance(args, dict) else {},
        )
        try:
            decision = evaluate(self.policy.policy, req)
        except Exception:
            log.exception("policy evaluation failed; denying (fail closed)")
            raise ShieldError(
                ShieldErrorCode.INTERNAL_FAIL_CLOSED, "policy evaluation failed; request denied"
            ) from None
        ctx.extra["decision"] = decision
        ctx.extra["policy_target"] = req.target
        if decision.action == "deny":
            raise ShieldError(
                ShieldErrorCode.POLICY_DENIED, decision.reason, rule_id=decision.rule_label
            )
        if decision.action == "require_approval":
            await self._await_approval(ctx, req, decision)
        return params

    async def after_call(
        self, ctx: RequestContext, upstream: str, params: JSONObject, result: JSONObject
    ) -> JSONObject:
        decision: Decision | None = ctx.extra.get("decision")
        if decision is not None and decision.action == "redact" and decision.redact is not None:
            patterns = [re.compile(p) for p in decision.redact.patterns]
            result = self._redact(
                result, patterns, decision.redact.replacement, decision.redact.builtin
            )
        return result

    def _redact(
        self,
        result: JSONObject,
        patterns: list[re.Pattern[str]],
        replacement: str,
        builtin: tuple[str, ...],
    ) -> JSONObject:
        out: Any = {
            k: v
            for k, v in result.items()
            if k not in ("content", "structuredContent", "contents", "messages")
        }
        for key in ("content", "structuredContent", "contents", "messages"):
            if key in result:
                out[key] = mask_patterns(result[key], patterns, replacement)
        return out  # type: ignore[no-any-return]

    # ------------------------------------------------------------------ approvals

    async def _await_approval(
        self, ctx: RequestContext, req: PolicyRequest, decision: Decision
    ) -> None:
        timeout = decision.approval_timeout_s or self.policy.policy.approval_timeout_s
        aid = await anyio.to_thread.run_sync(
            lambda: self.store.create_approval(
                identity=req.identity,
                method=req.method,
                upstream=req.upstream,
                target=req.target,
                rule_id=decision.rule_id,
                reason=decision.reason,
                arguments=scrub_keys(dict(req.arguments)),
                timeout_s=timeout,
            )
        )
        ctx.extra["approval_id"] = aid
        log.warning(
            "APPROVAL NEEDED [%s] %s wants %s (rule %s). Approve: mcpshield approvals approve %s",
            aid,
            req.identity,
            req.target,
            decision.rule_label,
            aid,
        )
        event = self._approval_events.setdefault(aid, anyio.Event())
        deadline = time.monotonic() + timeout
        try:
            while True:
                a = await anyio.to_thread.run_sync(self.store.get_approval, aid)
                if a is not None and a.status == "approved":
                    log.info("approval %s granted by %s", aid, a.decided_by)
                    return
                if a is not None and a.status == "denied":
                    raise ShieldError(
                        ShieldErrorCode.APPROVAL_DENIED,
                        f"a human denied this call{': ' + a.note if a.note else ''}",
                        rule_id=decision.rule_label,
                        data={"approvalId": aid},
                    )
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    await anyio.to_thread.run_sync(self.store.expire_approvals)
                    raise ShieldError(
                        ShieldErrorCode.APPROVAL_TIMEOUT,
                        f"no human approved this call within {timeout:g}s",
                        rule_id=decision.rule_label,
                        data={"approvalId": aid},
                    )
                with anyio.move_on_after(min(APPROVAL_POLL_S, remaining)):
                    await event.wait()
        except anyio.get_cancelled_exc_class():
            with anyio.CancelScope(shield=True):
                await anyio.to_thread.run_sync(
                    lambda: self.store.decide(aid, "cancelled", by="client")
                )
            raise
        finally:
            self._approval_events.pop(aid, None)

    def wake_approval(self, aid: str) -> None:
        ev = self._approval_events.get(aid)
        if ev is not None:
            ev.set()

"""Policy evaluation, policy loading and hot reload.

Evaluation is pure and deterministic: ``evaluate(policy, request) -> Decision``.
The gateway calls it on every routed request; ``mcpshield policy test`` calls
the same function, so what the CLI prints is exactly what the gateway does.
"""

from __future__ import annotations

import functools
import logging
import posixpath
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import anyio
import yaml
from pydantic import ValidationError

from mcpshield.policy.models import (
    Action,
    ArgConstraint,
    Match,
    Policy,
    RedactSpec,
    Rule,
    TimeWindow,
)

log = logging.getLogger(__name__)

#: Argument values longer than this are only partially examined by regexes
#: (protects against pathological inputs; operators write the regexes).
MAX_SCAN_CHARS = 100_000
_DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
_MISSING = object()


class PolicyError(Exception):
    """The policy file can't be loaded or is invalid."""


@dataclass(frozen=True)
class PolicyRequest:
    identity: str
    method: str  # tools/call | prompts/get | resources/read
    upstream: str
    #: Namespaced tool/prompt name, or the resource URI.
    target: str
    arguments: Mapping[str, Any] = field(default_factory=dict)
    now: datetime | None = None


@dataclass(frozen=True)
class Decision:
    action: Action
    rule_id: str | None  # None = the default decided
    reason: str
    redact: RedactSpec | None = None
    approval_timeout_s: float | None = None
    #: Why earlier rules did not match (filled when ``explain=True``).
    trace: tuple[str, ...] = ()

    @property
    def rule_label(self) -> str:
        return self.rule_id or "default"


# --------------------------------------------------------------------------- globbing


@functools.lru_cache(maxsize=4096)
def glob_regex(pattern: str) -> re.Pattern[str]:
    """``*`` = any run within a ``/`` segment, ``**`` = across segments, ``?`` = one char."""
    out: list[str] = []
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if c == "*":
            if pattern.startswith("**/", i):
                out.append("(?:.*/)?")
                i += 3
                continue
            if pattern.startswith("**", i):
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "[":
            end = pattern.find("]", i + 1)
            if end == -1:
                out.append(re.escape(c))
            else:
                body = pattern[i + 1 : end].replace("\\", "\\\\")
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append(f"[{body}]")
                i = end
        else:
            out.append(re.escape(c))
        i += 1
    return re.compile("^" + "".join(out) + "$", re.DOTALL)


def glob_match(pattern: str, value: str) -> bool:
    return glob_regex(pattern).match(value) is not None


def any_glob(patterns: tuple[str, ...] | None, value: str) -> bool:
    return patterns is None or any(glob_match(p, value) for p in patterns)


def normalise_path(value: str) -> str | None:
    """POSIX-normalise an absolute path; ``None`` if it isn't one we can trust."""
    if "\x00" in value or not value.startswith("/"):
        return None
    norm = posixpath.normpath(value)
    if norm.startswith("//"):  # POSIX allows a leading '//' to mean something else
        norm = "/" + norm.lstrip("/")
    return norm


# --------------------------------------------------------------------------- evaluation


def _target_selector(m: Match, method: str) -> tuple[str, ...] | None:
    return {"tools/call": m.tools, "prompts/get": m.prompts, "resources/read": m.resources}.get(
        method
    )


def _names_another_kind(m: Match, method: str) -> bool:
    """A rule that names only *other* kinds of targets doesn't apply here."""
    selectors = {"tools/call": m.tools, "prompts/get": m.prompts, "resources/read": m.resources}
    if selectors.get(method) is not None:
        return False
    return any(v is not None for k, v in selectors.items() if k != method)


def match_selectors(rule: Rule, req: PolicyRequest) -> str | None:
    """Return why the rule's selectors don't apply, or ``None`` if they do."""
    m = rule.match
    if not any_glob(m.identities, req.identity):
        return "identity"
    if not any_glob(m.upstreams, req.upstream):
        return "upstream"
    if _names_another_kind(m, req.method):
        return "kind"
    if not any_glob(_target_selector(m, req.method), req.target):
        return "target"
    return None


def _lookup(args: Mapping[str, Any], path: str) -> Any:
    node: Any = args
    for part in path.split("."):
        if not isinstance(node, Mapping) or part not in node:
            return _MISSING
        node = node[part]
    return node


def _num(v: Any) -> float | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, int | float):
        return float(v)
    return None


def _check_scalar(c: ArgConstraint, v: Any) -> bool:
    s = v if isinstance(v, str) else None
    set_ = c.model_fields_set
    if "equals" in set_ and v != c.equals:
        return False
    if c.in_ is not None and v not in c.in_:
        return False
    if c.not_in is not None and v in c.not_in:
        return False
    if c.glob is not None and (s is None or not glob_match(c.glob, s)):
        return False
    if c.not_glob is not None and (s is None or glob_match(c.not_glob, s)):
        return False
    if c.path is not None or c.not_path is not None:
        norm = normalise_path(s) if s is not None else None
        if norm is None:
            return False
        if c.path is not None and not glob_match(c.path, norm):
            return False
        if c.not_path is not None and glob_match(c.not_path, norm):
            return False
    if c.regex is not None and (s is None or not re.search(c.regex, s[:MAX_SCAN_CHARS])):
        return False
    if c.not_regex is not None and (
        s is None or len(s) > MAX_SCAN_CHARS or re.search(c.not_regex, s)
    ):
        return False  # (too long to vet completely = not proven safe)
    if c.min is not None or c.max is not None:
        n = _num(v)
        if n is None:
            return False
        if c.min is not None and n < c.min:
            return False
        if c.max is not None and n > c.max:
            return False
    if c.max_length is not None:
        length = len(v) if isinstance(v, str | list | dict) else None
        if length is None or length > c.max_length:
            return False
    return True


def check_constraint(c: ArgConstraint, value: Any) -> bool:
    if value is _MISSING:
        return c.exists is False
    if c.exists is False:
        return False
    if isinstance(value, list) and not (c.max_length is not None or "equals" in c.model_fields_set):
        # every element must satisfy it (an empty list satisfies nothing)
        return bool(value) and all(_check_scalar(c, v) for v in value)
    return _check_scalar(c, value)


def in_window(w: TimeWindow, now: datetime) -> bool:
    local = now.astimezone(ZoneInfo(w.tz))
    if w.days is not None and _DAYS[local.weekday()] not in w.days:
        return False
    if w.between is not None:
        start, end = w.between
        t = local.time().replace(tzinfo=None)
        inside = start <= t < end if start <= end else (t >= start or t < end)  # overnight
        if not inside:
            return False
    return True


def evaluate(policy: Policy, req: PolicyRequest, *, explain: bool = False) -> Decision:
    trace: list[str] = []
    now = req.now or datetime.now().astimezone()
    for rule in policy.rules:
        why = match_selectors(rule, req)
        if why is None:
            for path, c in rule.when.items():
                if not check_constraint(c, _lookup(req.arguments, path)):
                    why = f"argument '{path}' constraint"
                    break
        if why is None and rule.time is not None and not in_window(rule.time, now):
            why = "time window"
        if why is not None:
            if explain:
                trace.append(f"{rule.id}: no ({why})")
            continue
        reason = (
            rule.reason
            or {
                "allow": "allowed by policy",
                "deny": "denied by policy",
                "require_approval": "requires human approval",
                "redact": "allowed with redaction",
            }[rule.action]
        )
        return Decision(
            action=rule.action,
            rule_id=rule.id,
            reason=reason,
            redact=rule.redact,
            approval_timeout_s=rule.approval_timeout_s or policy.approval_timeout_s,
            trace=tuple(trace),
        )
    reason = policy.default_reason if policy.default == "deny" else "allowed by the policy default"
    return Decision(action=policy.default, rule_id=None, reason=reason, trace=tuple(trace))


def visible(policy: Policy, identity: str, method: str, upstream: str, target: str) -> bool:
    """May this client see the item in lists at all?

    Hidden = it could never be allowed: the first rule whose selectors apply
    (ignoring argument and time conditions, which can't be known when listing)
    is an unconditional ``deny``, or no rule applies and the default is ``deny``.
    Least privilege: a client doesn't learn about tools it may not use.
    """
    req = PolicyRequest(identity, method, upstream, target)
    for rule in policy.rules:
        if match_selectors(rule, req) is not None:
            continue
        return not (rule.action == "deny" and not rule.when and rule.time is None)
    return policy.default != "deny"


# --------------------------------------------------------------------------- loading


def parse_policy(data: Any, *, source: str = "<policy>") -> Policy:
    if not isinstance(data, dict):
        raise PolicyError(f"{source}: policy root must be a mapping")
    try:
        return Policy.model_validate(data)
    except ValidationError as e:
        lines = [f"  {'.'.join(str(p) for p in err['loc'])}: {err['msg']}" for err in e.errors()]
        raise PolicyError(f"{source}: invalid policy:\n" + "\n".join(lines)) from None


def load_policy(path: Path) -> Policy:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise PolicyError(f"policy file not found: {path}") from None
    except yaml.YAMLError as e:
        raise PolicyError(f"{path}: invalid YAML: {e}") from None
    return parse_policy(raw if raw is not None else {}, source=str(path))


#: Used when no policy file is configured: deny everything (fail closed).
DENY_ALL = Policy(default="deny", default_reason="no policy is configured (policy.file)")


class PolicyHolder:
    """The current policy, swapped atomically on reload.

    Reload keeps the last good policy if the new file is invalid, and logs why.
    """

    def __init__(self, path: Path | None) -> None:
        self.path = path
        self.policy = load_policy(path) if path is not None else DENY_ALL
        self.version = 1

    def reload(self) -> bool:
        if self.path is None:
            return False
        try:
            new = load_policy(self.path)
        except PolicyError as e:
            log.error("policy reload failed, keeping the previous policy: %s", e)
            return False
        self.policy = new
        self.version += 1
        log.info("policy reloaded from %s (%d rules)", self.path, len(new.rules))
        return True

    async def watch(self) -> None:
        """Reload whenever the file changes (no restart needed)."""
        if self.path is None:
            return
        from watchfiles import awatch

        target = str(self.path)  # already absolute (config resolves paths)
        # Watch the directory: editors often replace the file (rename) on save.
        async for changes in awatch(
            self.path.parent, debounce=200, recursive=False, rust_timeout=300
        ):
            if any(p == target for _, p in changes):
                await anyio.to_thread.run_sync(self.reload)

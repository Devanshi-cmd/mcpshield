"""Sample requests for ``mcpshield policy test`` (policy-as-code tests)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from mcpshield.policy.engine import Decision, PolicyRequest, evaluate
from mcpshield.policy.models import Policy
from mcpshield.proxy.catalog import split_namespaced

_METHOD_FOR = {"tool": "tools/call", "prompt": "prompts/get", "resource": "resources/read"}


class SampleError(Exception):
    pass


@dataclass(frozen=True)
class Sample:
    name: str
    identity: str
    method: str
    upstream: str
    target: str
    arguments: dict[str, Any] = field(default_factory=dict)
    at: datetime | None = None
    expect: str | None = None

    def request(self) -> PolicyRequest:
        return PolicyRequest(
            self.identity, self.method, self.upstream, self.target, self.arguments, self.at
        )


@dataclass(frozen=True)
class SampleResult:
    sample: Sample
    decision: Decision

    @property
    def expected(self) -> str | None:
        return self.sample.expect

    @property
    def ok(self) -> bool:
        return self.expected is None or self.expected == self.decision.action


def parse_sample(i: int, raw: Any) -> Sample:
    where = f"request #{i}"
    if not isinstance(raw, dict):
        raise SampleError(f"{where}: must be a mapping")
    kinds = [k for k in _METHOD_FOR if k in raw]
    if len(kinds) != 1:
        raise SampleError(f"{where}: give exactly one of tool / prompt / resource")
    kind = kinds[0]
    target = str(raw[kind])
    upstream = raw.get("upstream")
    if kind != "resource":
        parts = split_namespaced(target)
        if parts is None:
            raise SampleError(f"{where}: {kind} must be namespaced, e.g. github__create_issue")
        upstream = upstream or parts[0]
    if not upstream:
        raise SampleError(f"{where}: resource samples need 'upstream'")
    args = raw.get("arguments") or {}
    if not isinstance(args, dict):
        raise SampleError(f"{where}: arguments must be a mapping")
    at = raw.get("at")
    if isinstance(at, str):
        at = datetime.fromisoformat(at)
    if at is not None and not isinstance(at, datetime):
        raise SampleError(f"{where}: 'at' must be an ISO-8601 timestamp")
    if at is not None and at.tzinfo is None:
        raise SampleError(f"{where}: 'at' needs a timezone offset")
    expect = raw.get("expect")
    if expect is not None and expect not in ("allow", "deny", "require_approval", "redact"):
        raise SampleError(f"{where}: unknown expect {expect!r}")
    return Sample(
        name=str(raw.get("name") or f"#{i}"),
        identity=str(raw.get("identity", "local")),
        method=_METHOD_FOR[kind],
        upstream=str(upstream),
        target=target,
        arguments=args,
        at=at,
        expect=expect,
    )


def load_samples(path: Path) -> list[Sample]:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise SampleError(f"file not found: {path}") from None
    except yaml.YAMLError as e:
        raise SampleError(f"{path}: invalid YAML: {e}") from None
    items = raw.get("requests") if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        raise SampleError(f"{path}: expected a list (or a 'requests:' list)")
    return [parse_sample(i, r) for i, r in enumerate(items, 1)]


def run_samples(
    policy: Policy, samples: list[Sample], *, explain: bool = False
) -> list[SampleResult]:
    return [SampleResult(s, evaluate(policy, s.request(), explain=explain)) for s in samples]

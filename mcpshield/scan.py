"""``mcpshield scan``: static review of servers' tools and prompts.

Connects to each server exactly like the gateway would (clean environment,
size limits, timeouts), lists its tools and prompts, and runs the
definition detectors (poisoning + cross-server shadowing). Nothing is
pinned and no tool is called.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import anyio
import yaml

from mcpshield.config import ConfigError, ShieldConfig, load_config, parse_config
from mcpshield.detect.base import Report
from mcpshield.detect.poisoning import scan_definition
from mcpshield.detect.shadowing import scan_catalog
from mcpshield.errors import ShieldError
from mcpshield.proxy.catalog import Kind
from mcpshield.proxy.client_upstreams import ClientUpstreams
from mcpshield.proxy.jsonrpc import JsonRpcError


class ScanError(Exception):
    pass


@dataclass
class ScanItem:
    upstream: str
    kind: str
    name: str
    report: Report

    @property
    def label(self) -> str:
        return f"{self.upstream}__{self.name}" + (
            "" if self.kind == "tools" else f" ({self.kind[:-1]})"
        )


@dataclass
class ScanResult:
    items: list[ScanItem] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)

    def count(self, verdict: str) -> int:
        return sum(1 for i in self.items if i.report.verdict.label == verdict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "items": [
                {
                    "upstream": i.upstream,
                    "kind": i.kind,
                    "name": i.name,
                    "verdict": i.report.verdict.label,
                    "score": round(i.report.score, 3),
                    "findings": [f.to_dict() for f in i.report.findings],
                }
                for i in self.items
            ],
            "errors": self.errors,
        }


def _from_client_config(data: dict[str, Any], base: Path) -> ShieldConfig:
    """Translate ``{"mcpServers": {...}}`` (Claude / Cursor / .mcp.json) into upstreams."""
    upstreams: dict[str, Any] = {}
    import re

    for raw_name, spec in (data.get("mcpServers") or {}).items():
        name = re.sub(r"[^a-z0-9-]", "-", str(raw_name).lower()).strip("-")[:32] or "server"
        if not name[0].isalpha():
            name = "s-" + name
        if not isinstance(spec, dict):
            continue
        if "url" in spec:
            upstreams[name] = {"transport": "http", "url": spec["url"]}
        elif "command" in spec:
            env = {k: str(v) for k, v in (spec.get("env") or {}).items()}
            upstreams[name] = {
                "transport": "stdio",
                "command": spec["command"],
                "args": [str(a) for a in spec.get("args") or []],
                "inherit_env": ["PATH", "HOME"],
                "env": env,
            }
    if not upstreams:
        raise ScanError("no servers found under 'mcpServers'")
    return parse_config({"upstreams": upstreams}, base_dir=base, environ={})


def load_scan_config(path: Path) -> ShieldConfig:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise ScanError(f"file not found: {path}") from None
    try:
        data = json.loads(text) if path.suffix == ".json" else yaml.safe_load(text)
    except (json.JSONDecodeError, yaml.YAMLError) as e:
        raise ScanError(f"cannot parse {path}: {e}") from None
    try:
        if isinstance(data, dict) and "mcpServers" in data:
            return _from_client_config(data, path.parent.resolve())
        return load_config(path)
    except ConfigError as e:
        raise ScanError(str(e)) from None


async def run_scan(config: ShieldConfig) -> ScanResult:
    result = ScanResult()
    async with anyio.create_task_group() as tg:
        ups = ClientUpstreams("scanner", config, tg)
        catalogs: dict[str, dict[str, list[dict[str, Any]]]] = {"tools": {}, "prompts": {}}

        async def one(name: str) -> None:
            kinds: tuple[Kind, ...] = ("tools", "prompts")
            for kind in kinds:
                try:
                    catalogs[kind][name] = await ups.fetch_list(name, kind)
                except (ShieldError, JsonRpcError) as e:
                    result.errors.setdefault(name, str(e))
                    return

        async with anyio.create_task_group() as inner:
            for name in ups.names:
                inner.start_soon(one, name)
        ups.close_all("scan finished")
        tg.cancel_scope.cancel()
    for kind, per_upstream in catalogs.items():
        shadow = scan_catalog(per_upstream) if kind == "tools" else {}
        for upstream in sorted(per_upstream):
            for item in per_upstream[upstream]:
                name = str(item.get("name"))
                rep = scan_definition(item) + shadow.get((upstream, name), Report())
                result.items.append(ScanItem(upstream, kind, name, rep))
    result.items.sort(key=lambda i: (-int(i.report.verdict), -i.report.score, i.label))
    return result

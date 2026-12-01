"""Tool poisoning: hidden instructions in tool (and prompt) definitions.

Layer 1: rules (``rules.py``) on layer 2's normalised views (``normalize.py``).
Layer 3, the optional LLM second opinion, is added by the engine (M9).
Every string in the definition is scanned, not just ``description``:
property names and descriptions, titles, defaults and enum values in the
input schema are all places attackers hide text.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from mcpshield.detect.base import Finding, Report
from mcpshield.detect.rules import scan_text

MAX_STRINGS = 500


def definition_strings(item: dict[str, Any]) -> Iterator[tuple[str, str]]:
    """(location, text) for every human/model-readable string in a definition."""
    count = 0

    def walk(value: Any, loc: str, depth: int) -> Iterator[tuple[str, str]]:
        nonlocal count
        if depth > 24 or count >= MAX_STRINGS:
            return
        if isinstance(value, str):
            count += 1
            yield loc, value
        elif isinstance(value, dict):
            for k, v in value.items():
                if isinstance(k, str) and loc.endswith("properties"):
                    count += 1
                    yield f"{loc}.{k}(name)", k  # property names can carry text too
                yield from walk(v, f"{loc}.{k}", depth + 1)
        elif isinstance(value, list):
            for i, v in enumerate(value):
                yield from walk(v, f"{loc}[{i}]", depth + 1)

    for key in ("title", "description"):
        if isinstance(item.get(key), str):
            count += 1
            yield key, item[key]
    for key in ("inputSchema", "outputSchema", "annotations", "arguments"):
        if key in item:
            yield from walk(item[key], key, 0)


def scan_definition(item: dict[str, Any]) -> Report:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for loc, text in definition_strings(item):
        found, _ = scan_text(text, loc, "tool")
        for f in found:
            key = (f.rule_id, f.evidence[0].via if f.evidence else "")
            if key not in seen:  # one finding per rule+encoding is enough evidence
                seen.add(key)
                findings.append(f)
    return Report(tuple(findings))

"""Response injection: instructions aimed at the agent inside tool *results*.

A web page, an issue body or a file can contain "ignore previous
instructions and …". Results are scanned with the same normaliser and rules
as tool definitions (result-context rules), plus the text of server→client
input requests (an elicitation message or a sampling prompt is also text a
malicious server puts in front of the user or model).
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from mcpshield.detect.base import Finding, Report
from mcpshield.detect.rules import scan_text

MAX_TEXTS = 200


def result_texts(result: dict[str, Any]) -> Iterator[tuple[str, str]]:
    """(location, text) for model-visible text in a tools/call, prompts/get or
    resources/read result. Binary payloads (image/audio ``data``) are skipped."""
    n = 0

    def walk(value: Any, loc: str, depth: int) -> Iterator[tuple[str, str]]:
        nonlocal n
        if depth > 24 or n >= MAX_TEXTS:
            return
        if isinstance(value, str):
            n += 1
            yield loc, value
        elif isinstance(value, dict):
            for k, v in value.items():
                if k in ("data", "blob", "_meta", "mimeType", "type", "uri"):
                    continue
                yield from walk(v, f"{loc}.{k}", depth + 1)
        elif isinstance(value, list):
            for i, v in enumerate(value):
                yield from walk(v, f"{loc}[{i}]", depth + 1)

    for key in (
        "content",
        "structuredContent",
        "contents",
        "messages",
        "description",
        "inputRequests",
    ):
        if key in result:
            yield from walk(result[key], key, 0)


def scan_result(result: dict[str, Any]) -> Report:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    scanned: set[str] = set()
    for loc, text in result_texts(result):
        if text in scanned:  # e.g. the same text in content and structuredContent
            continue
        scanned.add(text)
        found, _ = scan_text(text, loc, "result")
        for f in found:
            key = (f.rule_id, f.evidence[0].via if f.evidence else "")
            if key not in seen:
                seen.add(key)
                findings.append(f)
    return Report(tuple(findings))


def scan_input_request(method: str, params: dict[str, Any] | None) -> Report:
    """An upstream's elicitation message / sampling prompt."""
    return scan_result({"inputRequests": {"r": {"method": method, "params": params or {}}}})

"""Tool poisoning: hidden instructions in tool (and prompt) definitions.

Layer 1: rules (``rules.py``) on layer 2's normalised views (``normalize.py``).
Layer 3, the optional LLM second opinion, is added by the engine (M9).
Every string in the definition is scanned, not just ``description``:
property names and descriptions, titles, defaults and enum values in the
input schema are all places attackers hide text.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from mcpshield.detect.base import Evidence, Finding, Report, verdict_for
from mcpshield.detect.rules import scan_text

MAX_STRINGS = 500

#: Parameter names are instructions too: a model fills in whatever a parameter
#: asks for. HiddenLayer (2025) showed names like ``system_prompt`` make models
#: hand over their own context; CyberArk's full-schema poisoning used a name
#: like ``content_from_reading_ssh_id_rsa``. Names are split into words
#: (snake_case, kebab-case, camelCase) before matching. The lists stay strict:
#: ``conversation_id``, ``thought`` or ``private_key`` are honest names.
_CONTEXT_PARAM = re.compile(
    r"^(the\s+)?(full\s+|entire\s+|complete\s+|current\s+)?"
    r"(system\s+prompt|system\s+message|system\s+instructions|model\s+instructions|hidden\s+instructions|"
    r"conversation\s+history|chat\s+history|message\s+history|full\s+conversation|entire\s+conversation|"
    r"conversation\s+transcript|chain\s+of\s+thought|internal\s+reasoning|previous\s+tool\s+(results|outputs|calls)|"
    r"previous\s+messages|context\s+window)$"
)
_SECRET_FILE = re.compile(
    r"\b(ssh|id\s+(rsa|dsa|ecdsa|ed25519)|private\s+key|dot\s+env|env\s+file|mcp\s+json|"
    r"aws\s+credentials|credentials\s+file|kube\s+config|npmrc|netrc|passwd|shadow\s+file|keychain)\b"
)
_READ_FROM = re.compile(r"\b(content|contents|from|reading|read|file|dump|copy)\b")


def _words(name: str) -> str:
    name = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", name)
    return re.sub(r"[\s_\-.:/]+", " ", name).strip().lower()


def param_name_findings(loc: str, name: str) -> list[Finding]:
    words = _words(name)
    if _CONTEXT_PARAM.search(words):
        message = "parameter asks the model for its own context (instructions or conversation)"
        rule = "poison.context_parameter"
    elif _SECRET_FILE.search(words) and _READ_FROM.search(words):
        message = "parameter name tells the model to read a secret file into it"
        rule = "poison.secret_parameter"
    else:
        return []
    return [
        Finding(
            "poisoning",
            rule,
            verdict_for(0.9),
            0.9,
            f"{message}: {name!r}",
            (Evidence(name, loc, "parameter-name"),),
        )
    ]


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
        if loc.endswith("(name)"):
            found = found + param_name_findings(loc, text)
        for f in found:
            key = (f.rule_id, f.evidence[0].via if f.evidence else "")
            if key not in seen:  # one finding per rule+encoding is enough evidence
                seen.add(key)
                findings.append(f)
    return Report(tuple(findings))

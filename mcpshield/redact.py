"""Masking helpers shared by policy redaction, approvals and the audit log."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

#: Argument/field names whose values are always masked before being stored
#: or displayed (approval queue, audit log). Value-based detection is the
#: DLP detector's job (M5); this catches the obvious cases by name.
SENSITIVE_KEY_RE = re.compile(
    r"(?i)(pass(word|wd|phrase)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|"
    r"authorization|auth|cookie|session|credential|bearer)"
)
MASK = "[REDACTED]"


def map_strings(value: Any, fn: Callable[[str], str], *, max_depth: int = 64) -> Any:
    """Return a copy of a JSON value with ``fn`` applied to every string *value*."""
    if max_depth <= 0:
        return value
    if isinstance(value, str):
        return fn(value)
    if isinstance(value, list):
        return [map_strings(v, fn, max_depth=max_depth - 1) for v in value]
    if isinstance(value, dict):
        return {k: map_strings(v, fn, max_depth=max_depth - 1) for k, v in value.items()}
    return value


def mask_patterns(value: Any, patterns: list[re.Pattern[str]], replacement: str = MASK) -> Any:
    def sub(s: str) -> str:
        for p in patterns:
            s = p.sub(replacement, s)
        return s

    return map_strings(value, sub)


def scrub_keys(value: Any, *, max_depth: int = 64) -> Any:
    """Mask values stored under sensitive-looking keys (recursively)."""
    if max_depth <= 0:
        return value
    if isinstance(value, list):
        return [scrub_keys(v, max_depth=max_depth - 1) for v in value]
    if isinstance(value, dict):
        return {
            k: (
                MASK
                if isinstance(k, str) and SENSITIVE_KEY_RE.search(k) and v not in (None, "")
                else scrub_keys(v, max_depth=max_depth - 1)
            )
            for k, v in value.items()
        }
    return value

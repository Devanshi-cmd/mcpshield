"""Rug-pull protection: pin each tool definition, quarantine it if it changes.

The SHA-256 covers everything a model reads about a tool (name, title,
description, schemas, annotations): any change after approval means the
tool is quarantined (hidden and uncallable) until a human approves the new
definition after looking at the diff. Pins are global per (upstream, tool),
so one client seeing a change protects every client.
"""

from __future__ import annotations

import difflib
import hashlib
import json
from typing import Any

#: Fields that don't change what the model is told (or are protocol plumbing).
IGNORED_FIELDS = frozenset({"_meta", "icons"})


def canonical(definition: dict[str, Any]) -> str:
    d = {k: v for k, v in definition.items() if k not in IGNORED_FIELDS}
    return json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def definition_hash(definition: dict[str, Any]) -> str:
    return hashlib.sha256(canonical(definition).encode()).hexdigest()


def pretty(definition: Any) -> list[str]:
    if not isinstance(definition, dict):
        return []
    d = {k: v for k, v in definition.items() if k not in IGNORED_FIELDS}
    return json.dumps(d, sort_keys=True, indent=2, ensure_ascii=False).splitlines()


def diff(old: Any, new: Any, name: str = "tool") -> str:
    return "\n".join(
        difflib.unified_diff(
            pretty(old), pretty(new), f"{name} (approved)", f"{name} (current)", lineterm=""
        )
    )


def side_by_side(old: Any, new: Any) -> list[dict[str, Any]]:
    """Rows for a two-column diff view (dashboard): {op, left, right}."""
    a, b = pretty(old), pretty(new)
    rows: list[dict[str, Any]] = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(a=a, b=b, autojunk=False).get_opcodes():
        if tag == "equal":
            rows += [
                {"op": "same", "left": a[i], "right": b[j]}
                for i, j in zip(range(i1, i2), range(j1, j2), strict=True)
            ]
        else:
            left, right = a[i1:i2], b[j1:j2]
            for k in range(max(len(left), len(right))):
                rows.append(
                    {
                        "op": "change"
                        if tag == "replace"
                        else ("del" if tag == "delete" else "add"),
                        "left": left[k] if k < len(left) else None,
                        "right": right[k] if k < len(right) else None,
                    }
                )
    return rows

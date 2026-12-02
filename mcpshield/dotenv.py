"""Minimal ``.env`` loader (no dependency).

Lines are ``KEY=value`` (an ``export`` prefix, quotes and ``#`` comments are
allowed). Variables already set in the real environment win, and empty values
are skipped, so a placeholder like ``ANTHROPIC_API_KEY=`` changes nothing.
Values are never printed or logged.
"""

from __future__ import annotations

import os
import re
from collections.abc import MutableMapping
from pathlib import Path

_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")


def parse(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = _LINE.match(line)
        if not m:
            continue
        key, value = m.group(1), m.group(2)
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        else:
            value = re.sub(r"\s+#.*$", "", value)  # trailing comment on an unquoted value
        out[key] = value
    return out


def load(path: Path = Path(".env"), environ: MutableMapping[str, str] | None = None) -> list[str]:
    """Load ``path`` into ``environ`` (default ``os.environ``); return the names set."""
    env = os.environ if environ is None else environ
    try:
        text = path.read_text(encoding="utf-8")
    except (FileNotFoundError, IsADirectoryError, PermissionError):
        return []
    loaded = []
    for key, value in parse(text).items():
        if value and key not in env:
            env[key] = value
            loaded.append(key)
    return loaded

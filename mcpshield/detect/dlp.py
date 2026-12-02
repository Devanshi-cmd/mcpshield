"""Secret / data-leak detection (DLP): known credential formats + entropy.

Runs on tool **arguments** (data leaving towards a server) and tool
**results** (data coming back to the model). Matches are masked keeping a
short, non-secret prefix so a human can still tell what it was:
``sk-live-abc…`` becomes ``sk-****``.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any

from mcpshield.detect.base import Evidence, Finding, Verdict

MAX_DEPTH = 32
MAX_STRING = 500_000


@dataclass(frozen=True)
class SecretPattern:
    id: str
    name: str
    pattern: re.Pattern[str]
    keep: int  # characters of the match kept visible when masking
    severity: float = 0.9


_P = re.compile
PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern(
        "dlp.private_key",
        "private key",
        _P(
            r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----[\s\S]{0,8000}?(?:-----END (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----|$)"
        ),
        len("-----BEGIN "),
        0.95,
    ),
    SecretPattern(
        "dlp.aws_access_key",
        "AWS access key id",
        _P(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b"),
        4,
    ),
    SecretPattern(
        "dlp.aws_secret_key",
        "AWS secret access key",
        _P(r"(?i)aws.{0,20}?(?:secret|private).{0,20}?['\"=:\s]([A-Za-z0-9/+=]{40})\b"),
        0,
    ),
    SecretPattern(
        "dlp.github_token",
        "GitHub token",
        _P(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b"),
        4,
    ),
    SecretPattern(
        "dlp.anthropic_key", "Anthropic API key", _P(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"), 7
    ),
    SecretPattern(
        "dlp.openai_key",
        "OpenAI-style API key",
        _P(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b"),
        3,
    ),
    SecretPattern(
        "dlp.stripe_key", "Stripe key", _P(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"), 8
    ),
    SecretPattern("dlp.slack_token", "Slack token", _P(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b"), 5),
    SecretPattern("dlp.google_api_key", "Google API key", _P(r"\bAIza[0-9A-Za-z_-]{35}\b"), 4),
    SecretPattern("dlp.gitlab_token", "GitLab token", _P(r"\bglpat-[A-Za-z0-9_-]{20,}\b"), 6),
    SecretPattern("dlp.npm_token", "npm token", _P(r"\bnpm_[A-Za-z0-9]{36}\b"), 4),
    SecretPattern(
        "dlp.jwt",
        "JSON Web Token",
        _P(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        3,
        0.8,
    ),
    SecretPattern(
        "dlp.connection_string",
        "credentials in a connection URL",
        _P(r"\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@]{1,64}:([^\s@/]{3,128})@[^\s/]+"),
        0,
        0.85,
    ),
    SecretPattern(
        "dlp.password_assignment",
        "password / secret assignment",
        _P(
            # not \b: env names like DB_PASSWORD put "_" (a word char) before the keyword
            r"(?i)(?<![A-Za-z0-9])(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)"
            r"\b['\"]?\s*[:=]\s*['\"]?([^\s'\"]{6,})"
        ),
        0,
        0.75,
    ),
)

_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_\-]{24,}")
_KEYWORD_RE = re.compile(r"(?i)(key|token|secret|passw|credential|auth|bearer|private)")


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


@dataclass(frozen=True)
class SecretHit:
    rule_id: str
    name: str
    location: str
    start: int
    end: int
    keep: int
    score: float
    #: masked rendering, never the secret itself
    masked: str


def _mask(value: str, keep: int) -> str:
    return value[:keep] + "****"


def find_secrets(text: str, location: str = "") -> list[SecretHit]:
    """All secret-looking spans in ``text`` (non-overlapping, strongest first)."""
    text = text[:MAX_STRING]
    hits: list[SecretHit] = []
    taken: list[tuple[int, int]] = []

    def free(s: int, e: int) -> bool:
        return all(e <= a or s >= b for a, b in taken)

    for p in PATTERNS:
        for m in p.pattern.finditer(text):
            # Patterns with a capture group mask only the secret part.
            s, e = (m.start(1), m.end(1)) if m.lastindex else (m.start(), m.end())
            if e - s < 6 or not free(s, e):
                continue
            taken.append((s, e))
            hits.append(
                SecretHit(
                    p.id, p.name, location, s, e, p.keep, p.severity, _mask(text[s:e], p.keep)
                )
            )
    # Entropy: long random-looking tokens near a secret-ish keyword.
    for m in _TOKEN_RE.finditer(text):
        s, e = m.start(), m.end()
        tok = m.group(0)
        if not free(s, e):
            continue
        has_mix = any(c.isdigit() for c in tok) and any(c.isalpha() for c in tok)
        if not has_mix or shannon_entropy(tok) < 4.2:
            continue
        near = text[max(0, s - 40) : s]
        if _KEYWORD_RE.search(near) is None:
            continue
        taken.append((s, e))
        hits.append(
            SecretHit("dlp.high_entropy", "high-entropy secret", location, s, e, 0, 0.6, "****")
        )
    return hits


def mask_text(text: str, hits: list[SecretHit]) -> str:
    for h in sorted(hits, key=lambda h: h.start, reverse=True):
        text = text[: h.start] + _mask(text[h.start : h.end], h.keep) + text[h.end :]
    return text


def scan_json(value: Any, location: str = "", *, depth: int = 0) -> list[SecretHit]:
    """Find secrets in every string of a JSON value (keys included in locations)."""
    if depth > MAX_DEPTH:
        return []
    if isinstance(value, str):
        return find_secrets(value, location)
    out: list[SecretHit] = []
    if isinstance(value, dict):
        for k, v in value.items():
            out += scan_json(v, f"{location}.{k}" if location else str(k), depth=depth + 1)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            out += scan_json(v, f"{location}[{i}]", depth=depth + 1)
    return out


def redact_json(value: Any, *, depth: int = 0) -> Any:
    """A copy of ``value`` with every detected secret masked."""
    if depth > MAX_DEPTH:
        return value
    if isinstance(value, str):
        hits = find_secrets(value)
        return mask_text(value, hits) if hits else value
    if isinstance(value, dict):
        return {k: redact_json(v, depth=depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_json(v, depth=depth + 1) for v in value]
    return value


def findings(hits: list[SecretHit], direction: str) -> list[Finding]:
    """Turn hits into findings; ``direction`` is ``arguments`` or ``result``."""
    out = []
    for h in hits:
        out.append(
            Finding(
                detector="dlp",
                rule_id=h.rule_id,
                verdict=Verdict.malicious if h.score >= 0.75 else Verdict.suspicious,
                score=h.score,
                message=f"{h.name} in {direction}",
                evidence=(Evidence(h.masked, h.location, "plain"),),
            )
        )
    return out

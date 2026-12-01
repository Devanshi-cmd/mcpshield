"""Common detector interface: every detector returns :class:`Finding`s.

A finding carries a verdict (``clean`` / ``suspicious`` / ``malicious``), a
score in [0, 1], the evidence (exact snippets, where they were found, and
how they were decoded), and a stable rule id, so a human (or the dashboard)
can see *why* something was flagged.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Literal

Severity = Literal["low", "medium", "high"]
SEVERITY_SCORE: dict[Severity, float] = {"low": 0.2, "medium": 0.5, "high": 0.85}
MALICIOUS_AT = 0.75
SUSPICIOUS_AT = 0.35


class Verdict(IntEnum):
    clean = 0
    suspicious = 1
    malicious = 2

    @property
    def label(self) -> str:
        return self.name


@dataclass(frozen=True)
class Evidence:
    #: The matching text (truncated), exactly as scanned.
    snippet: str
    #: Where in the subject it was found, e.g. ``description`` or
    #: ``inputSchema.properties.path.description`` or ``arguments.token``.
    location: str = ""
    #: How the text was obtained: ``plain``, ``hidden-unicode``, ``unicode-tags``,
    #: ``base64``, ``hex``, ``percent``, ``homoglyph``...
    via: str = "plain"
    #: Character offsets of the match within the scanned text (for highlighting).
    start: int | None = None
    end: int | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"snippet": self.snippet, "location": self.location, "via": self.via}
        if self.start is not None:
            d["start"], d["end"] = self.start, self.end
        return d


@dataclass(frozen=True)
class Finding:
    detector: str  # poisoning | rug_pull | shadowing | injection | dlp | behaviour | llm
    rule_id: str  # stable id, e.g. "poison.override"
    verdict: Verdict
    score: float
    message: str
    evidence: tuple[Evidence, ...] = ()
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "detector": self.detector,
            "ruleId": self.rule_id,
            "verdict": self.verdict.label,
            "score": round(self.score, 3),
            "message": self.message,
            "evidence": [e.to_dict() for e in self.evidence[:5]],
            **({"extra": self.extra} if self.extra else {}),
        }


@dataclass(frozen=True)
class Report:
    """All findings for one subject, with the combined verdict."""

    findings: tuple[Finding, ...] = ()

    @property
    def score(self) -> float:
        return combine_scores([f.score for f in self.findings])

    @property
    def verdict(self) -> Verdict:
        if not self.findings:
            return Verdict.clean
        worst = max(f.verdict for f in self.findings)
        by_score = verdict_for(self.score)
        return max(worst, by_score)

    def top(self) -> Finding | None:
        if not self.findings:
            return None
        return max(self.findings, key=lambda f: (f.verdict, f.score))

    def __add__(self, other: Report) -> Report:
        return Report(self.findings + other.findings)


def combine_scores(scores: list[float]) -> float:
    """Noisy-OR: independent weak signals add up, one strong signal dominates."""
    p = 1.0
    for s in scores:
        p *= 1.0 - max(0.0, min(1.0, s))
    return 1.0 - p


def verdict_for(score: float) -> Verdict:
    if score >= MALICIOUS_AT:
        return Verdict.malicious
    if score >= SUSPICIOUS_AT:
        return Verdict.suspicious
    return Verdict.clean


def snippet(text: str, start: int, end: int, context: int = 30, limit: int = 160) -> str:
    """The match with a little context, single-line, bounded."""
    s = max(0, start - context)
    e = min(len(text), end + context)
    out = text[s:e].replace("\n", " ").replace("\r", " ")
    if len(out) > limit:
        out = out[:limit] + "…"
    return ("…" if s > 0 else "") + out + ("…" if e < len(text) else "")

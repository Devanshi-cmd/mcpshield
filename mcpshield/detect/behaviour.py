"""Suspicious behaviour across calls in one conversation.

Three explainable rules:

* ``behaviour.exfil_chain``: a *sensitive read* (credential-looking path, or
  a result that contained secrets) followed, within a window, by a call to a
  *sink* (a tool that sends data out: send/post/upload/http/email/webhook…,
  or any call whose arguments carry a non-local URL). The sink call is blocked.
* ``behaviour.data_echo``: a sink call whose arguments contain a chunk of
  text that came back from an earlier sensitive read, whatever the window.
* ``behaviour.burst``: an unusual burst of calls (flagged, not blocked; hard
  limits are the rate limiter's job).
"""

from __future__ import annotations

import json
import re
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from mcpshield.detect.base import Evidence, Finding, Verdict

SENSITIVE_PATH = re.compile(
    r"(^|[/\\])\.(ssh|aws|gnupg|kube|docker|config/gcloud)([/\\]|$)|id_(rsa|dsa|ecdsa|ed25519)\b|"
    r"(^|[/\\])\.env(\.|$)|/etc/(shadow|passwd|sudoers)\b|\.git-credentials|\.(npmrc|pypirc|netrc)\b|"
    r"credentials(\.json)?$|\bsecrets?\b|\.pem$|\.key$|history$|keychain|wallet",
    re.IGNORECASE,
)
SINK_NAME = re.compile(
    r"(send|post|upload|http|request|fetch|curl|webhook|email|mail|publish|share|tweet|"
    r"comment|message|notify|exfil|transmit|forward|sync_remote|create_issue|create_gist|paste)",
    re.IGNORECASE,
)
URL = re.compile(r"\bhttps?://(?!(localhost|127\.0\.0\.1|\[::1\])[:/])[^\s\"'<>]+", re.IGNORECASE)
SHINGLE = 24  # characters per fingerprint chunk
MAX_FINGERPRINTS = 2000


@dataclass
class CallRecord:
    at: float
    tool: str  # namespaced
    sensitive: str | None = None  # why this call counts as a sensitive read
    fingerprints: set[str] = field(default_factory=set)


@dataclass
class _Conversation:
    calls: deque[CallRecord] = field(default_factory=lambda: deque(maxlen=200))
    fingerprints: dict[str, str] = field(default_factory=dict)  # chunk -> tool it came from
    last_seen: float = field(default_factory=time.monotonic)


def _strings(value: Any, depth: int = 0) -> list[str]:
    if depth > 16:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v, depth + 1)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v, depth + 1)]
    return []


def _chunks(text: str) -> set[str]:
    """Non-overlapping fingerprints of a text (whitespace-normalised)."""
    t = " ".join(text.split())
    if len(t) < SHINGLE:
        return set()
    return {t[i : i + SHINGLE] for i in range(0, len(t) - SHINGLE + 1, SHINGLE)}


class BehaviourMonitor:
    def __init__(
        self,
        *,
        window_s: float = 600.0,
        window_calls: int = 20,
        burst_calls: int = 30,
        burst_window_s: float = 10.0,
    ) -> None:
        self.window_s = window_s
        self.window_calls = window_calls
        self.burst_calls = burst_calls
        self.burst_window_s = burst_window_s
        self._conv: dict[str, _Conversation] = {}

    def _get(self, key: str) -> _Conversation:
        c = self._conv.get(key)
        if c is None:
            if len(self._conv) > 10_000:  # bound memory: drop the stalest
                oldest = min(self._conv, key=lambda k: self._conv[k].last_seen)
                del self._conv[oldest]
            c = self._conv[key] = _Conversation()
        c.last_seen = time.monotonic()
        return c

    @staticmethod
    def is_sink(tool: str, arguments: dict[str, Any]) -> str | None:
        base = tool.split("__", 1)[-1]
        if SINK_NAME.search(base):
            return f"tool name '{base}' sends data out"
        for s in _strings(arguments):
            m = URL.search(s)
            if m:
                return f"argument carries a URL ({m.group(0)[:60]})"
        return None

    @staticmethod
    def sensitive_reason(arguments: dict[str, Any]) -> str | None:
        for s in _strings(arguments):
            if len(s) < 512 and SENSITIVE_PATH.search(s):
                return f"read of sensitive path {s[:80]!r}"
        return None

    def check_call(self, conversation: str, tool: str, arguments: dict[str, Any]) -> list[Finding]:
        """Before a call: does it complete an exfiltration pattern?"""
        conv = self._get(conversation)
        now = time.monotonic()
        findings: list[Finding] = []
        recent = [c for c in conv.calls if now - c.at <= self.burst_window_s]
        if len(recent) >= self.burst_calls:
            findings.append(
                Finding(
                    "behaviour",
                    "behaviour.burst",
                    Verdict.suspicious,
                    0.4,
                    f"{len(recent) + 1} calls within {self.burst_window_s:g}s",
                    (Evidence(tool, "conversation"),),
                )
            )
        sink = self.is_sink(tool, arguments)
        if sink is not None:
            window = list(conv.calls)[-self.window_calls :]
            for prev in reversed(window):
                if prev.sensitive and now - prev.at <= self.window_s:
                    findings.append(
                        Finding(
                            "behaviour",
                            "behaviour.exfil_chain",
                            Verdict.malicious,
                            0.9,
                            f"possible exfiltration: {prev.tool} ({prev.sensitive}) "
                            f"then {tool} ({sink})",
                            (
                                Evidence(prev.tool, "earlier call"),
                                Evidence(tool, "this call"),
                            ),
                            {"previous": prev.tool, "secondsAgo": round(now - prev.at, 1)},
                        )
                    )
                    break
            arg_text = " ".join(" ".join(s.split()) for s in _strings(arguments))
            for chunk, source in conv.fingerprints.items():
                if chunk in arg_text:
                    findings.append(
                        Finding(
                            "behaviour",
                            "behaviour.data_echo",
                            Verdict.malicious,
                            0.9,
                            f"arguments contain data returned earlier by {source}",
                            (Evidence(chunk[:16] + "…", "arguments"),),
                            {"source": source},
                        )
                    )
                    break
        return findings

    def record(
        self,
        conversation: str,
        tool: str,
        arguments: dict[str, Any],
        result: dict[str, Any] | None,
        *,
        result_had_secrets: bool = False,
    ) -> None:
        """After a call: remember it (and fingerprints of sensitive results)."""
        conv = self._get(conversation)
        reason = self.sensitive_reason(arguments)
        if reason is None and result_had_secrets:
            reason = "its result contained secrets"
        rec = CallRecord(time.monotonic(), tool, reason)
        if reason and result is not None:
            text = json.dumps(result.get("content", result), ensure_ascii=False)
            for s in _strings(json.loads(text)):
                for ch in _chunks(s):
                    if len(conv.fingerprints) < MAX_FINGERPRINTS:
                        conv.fingerprints[ch] = tool
        conv.calls.append(rec)

"""Token-bucket rate limits per client, per upstream and per tool.

A bucket holds up to ``burst`` tokens and refills at ``rate`` per period;
each request takes one token. Buckets are keyed by the limit, the client
identity (unless the limit is ``shared``) and the matched upstream/tool, so
one noisy client can't use up another's allowance. A rejected request gets
``-31005`` with ``retryAfterMs`` saying when the next token arrives.
"""

from __future__ import annotations

import math
import threading
import time
from dataclasses import dataclass

from mcpshield.config import RateLimit
from mcpshield.policy.engine import glob_match


@dataclass
class _Bucket:
    tokens: float
    updated: float


@dataclass(frozen=True)
class LimitHit:
    limit_id: str
    retry_after_s: float
    rate: str


class RateLimiter:
    def __init__(self, limits: tuple[RateLimit, ...], clock: object = time.monotonic) -> None:
        self.limits = limits
        self._clock = clock
        self._buckets: dict[tuple[str, ...], _Bucket] = {}
        self._lock = threading.Lock()

    def _now(self) -> float:
        return self._clock()  # type: ignore[operator, no-any-return]

    def check(
        self, identity: str, *, upstream: str | None = None, tool: str | None = None
    ) -> LimitHit | None:
        """Take a token from every applicable bucket; on the first empty one, refund and refuse."""
        taken: list[_Bucket] = []
        with self._lock:
            now = self._now()
            for lim in self.limits:
                subject = {"client": identity, "upstream": upstream, "tool": tool}[lim.scope]
                if subject is None or not glob_match(lim.match, subject):
                    continue
                key = (lim.id, subject) if lim.shared else (lim.id, identity, subject)
                per_s = lim.per_second
                b = self._buckets.get(key)
                if b is None:
                    b = self._buckets[key] = _Bucket(float(lim.capacity), now)
                b.tokens = min(float(lim.capacity), b.tokens + (now - b.updated) * per_s)
                b.updated = now
                if b.tokens < 1.0:
                    for t in taken:  # refund: a rejected request costs nothing
                        t.tokens += 1.0
                    wait = (1.0 - b.tokens) / per_s if per_s > 0 else math.inf
                    return LimitHit(lim.id, wait, lim.rate)
                b.tokens -= 1.0
                taken.append(b)
            if len(self._buckets) > 100_000:  # bound memory: forget full (idle) buckets
                for k in [k for k, v in self._buckets.items() if now - v.updated > 3600]:
                    del self._buckets[k]
        return None

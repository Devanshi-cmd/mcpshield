"""Gateway overhead for tools/call (p50/p95/p99) and throughput.

Baseline: a client talking straight to the upstream (the raw fixture server
over stdio). Gateway: the same client, in-process, talking to the gateway,
which talks to its own copy of the upstream over stdio. Measured with the
detectors (and policy, audit) on and off. The LLM layer is off.
"""

from __future__ import annotations

import itertools
import json
import statistics
import sys
import tempfile
import time
from contextlib import AsyncExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import anyio

from mcpshield.audit.log import AuditLog
from mcpshield.config import ShieldConfig, parse_config
from mcpshield.pipeline import Pipeline
from mcpshield.policy.engine import PolicyHolder
from mcpshield.proxy.core import Gateway
from mcpshield.proxy.hooks import Hooks
from mcpshield.proxy.jsonrpc import JSONObject
from mcpshield.proxy.session import StdioConnection
from mcpshield.proxy.transports import StdioProcessTransport, TransportClosed
from mcpshield.store import StateStore

FIXTURE = Path(__file__).resolve().parent.parent.parent / "tests" / "fixtures" / "raw_server.py"
ARGS = {"text": "The quick brown fox jumps over the lazy dog. " * 10}


@dataclass
class Stats:
    label: str
    samples: list[float]

    def pct(self, p: float) -> float:
        s = sorted(self.samples)
        return s[min(len(s) - 1, int(p / 100 * len(s)))] * 1000

    @property
    def p50(self) -> float:
        return statistics.median(self.samples) * 1000


async def _direct(n: int) -> Stats:
    t = await StdioProcessTransport.spawn(
        "bench", sys.executable, [str(FIXTURE), "legacy"], {"PATH": ""}, None, 1 << 22
    )
    try:
        await t.send(
            {
                "jsonrpc": "2.0",
                "id": 0,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "b"},
                },
            }
        )
        await t.receive()
        await t.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        samples = []
        for i in range(1, n + 1):
            t0 = time.perf_counter()
            await t.send(
                {
                    "jsonrpc": "2.0",
                    "id": i,
                    "method": "tools/call",
                    "params": {"name": "echo", "arguments": ARGS},
                }
            )
            while True:
                msg = await t.receive()
                if isinstance(msg, dict) and msg.get("id") == i:
                    break
            samples.append(time.perf_counter() - t0)
        return Stats("direct", samples[5:])
    finally:
        await t.aclose()


class _Pipe:
    """An in-memory client <-> gateway connection."""

    def __init__(self) -> None:
        self.c2g_tx, self.c2g_rx = anyio.create_memory_object_stream[object](1000)
        self.g2c_tx, self.g2c_rx = anyio.create_memory_object_stream[JSONObject](1000)

    async def send(self, msg: JSONObject) -> None:  # gateway side
        await self.g2c_tx.send(msg)

    async def receive(self) -> object:
        try:
            return await self.c2g_rx.receive()
        except (anyio.EndOfStream, anyio.ClosedResourceError):
            raise TransportClosed("closed") from None

    async def aclose(self) -> None:
        await self.g2c_tx.aclose()


def _config(tmp: Path) -> ShieldConfig:
    (tmp / "p.yaml").write_text("default: allow\n")
    return parse_config(
        {
            "upstreams": {
                "fx": {
                    "transport": "stdio",
                    "command": sys.executable,
                    "args": [str(FIXTURE), "legacy"],
                    "inherit_env": ["PATH"],
                }
            },
            "policy": {"file": str(tmp / "p.yaml"), "hot_reload": False},
            "audit": {"db_path": str(tmp / "a.db")},
            "state": {"db_path": str(tmp / "s.db")},
            "dashboard": {"enabled": False},
        },
        environ={},
    )


async def _through_gateway(
    n: int, detectors: bool, sessions: int = 1, duration_s: float = 0.0
) -> tuple[Stats, float]:
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        cfg = _config(tmp)
        hooks: Hooks
        if detectors:
            hooks = Pipeline(
                cfg,
                policy=PolicyHolder(cfg.policy.file),
                store=StateStore(cfg.state.db_path),
                audit=AuditLog(cfg.audit.db_path),
            )
        else:
            hooks = Hooks()
        samples: list[float] = []
        done_calls = 0
        async with Gateway(cfg, hooks) as gw, AsyncExitStack(), anyio.create_task_group() as tg:
            pipes = []
            for s in range(sessions):
                p = _Pipe()
                conn = StdioConnection(gw, p, f"client{s}")
                tg.start_soon(conn.run)
                pipes.append(p)

            async def call(p: _Pipe, rid: int, method: str, params: JSONObject) -> JSONObject:
                await p.c2g_tx.send(
                    {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}
                )
                while True:
                    m = await p.g2c_rx.receive()
                    if m.get("id") == rid:
                        return m

            ids = itertools.count(1)
            for p in pipes:
                await call(
                    p,
                    next(ids),
                    "initialize",
                    {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "clientInfo": {"name": "b"},
                    },
                )
                await call(p, next(ids), "tools/list", {})
            if duration_s:
                deadline = time.perf_counter() + duration_s

                async def worker(p: _Pipe) -> None:
                    nonlocal done_calls
                    while time.perf_counter() < deadline:
                        r = await call(
                            p, next(ids), "tools/call", {"name": "fx__echo", "arguments": ARGS}
                        )
                        assert "result" in r, r
                        done_calls += 1

                async with anyio.create_task_group() as wg:
                    for p in pipes:
                        wg.start_soon(worker, p)
                throughput = done_calls / duration_s
            else:
                for _ in range(n):
                    t0 = time.perf_counter()
                    r = await call(
                        pipes[0], next(ids), "tools/call", {"name": "fx__echo", "arguments": ARGS}
                    )
                    samples.append(time.perf_counter() - t0)
                    assert "result" in r, json.dumps(r)[:300]
                throughput = 0.0
            for p in pipes:
                await p.c2g_tx.aclose()
            tg.cancel_scope.cancel()
        return Stats(
            "gateway (detectors on)" if detectors else "gateway (detectors off)", samples[5:]
        ), throughput


@dataclass
class LatencyReport:
    rows: list[tuple[str, Stats]]
    throughput: list[tuple[str, int, float]]
    baseline_p50: float


async def run(
    n: int = 300, sessions: tuple[int, ...] = (1, 10, 50), duration_s: float = 3.0
) -> LatencyReport:
    direct = await _direct(n)
    off, _ = await _through_gateway(n, detectors=False)
    on, _ = await _through_gateway(n, detectors=True)
    thr: list[tuple[str, int, float]] = []
    for det in (False, True):
        for s in sessions:
            _, rps = await _through_gateway(0, detectors=det, sessions=s, duration_s=duration_s)
            thr.append(("on" if det else "off", s, rps))
    return LatencyReport(
        [
            ("direct to upstream", direct),
            ("gateway, detectors off", off),
            ("gateway, detectors on", on),
        ],
        thr,
        direct.p50,
    )


def summarise(r: LatencyReport) -> dict[str, Any]:
    return {
        label: {
            "p50_ms": round(s.p50, 3),
            "p95_ms": round(s.pct(95), 3),
            "p99_ms": round(s.pct(99), 3),
            "overhead_p50_ms": round(s.p50 - r.baseline_p50, 3),
        }
        for label, s in r.rows
    } | {
        "throughput": [
            {"detectors": d, "sessions": s, "calls_per_s": round(x, 1)} for d, s, x in r.throughput
        ]
    }

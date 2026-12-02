"""Run every attack with the gateway OFF and ON (``mcpshield demo``)."""

from __future__ import annotations

import json
import sqlite3
import sys
from collections.abc import Awaitable, Callable
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import yaml
from mcp import StdioServerParameters

from attacks.agent import DemoAgent, DirectSession, GatewaySession, Transcript, server_params
from attacks.lab import Lab
from attacks.scenarios import Scenario

REPO = Path(__file__).resolve().parent.parent
Mode = Literal["off", "on"]


@dataclass
class RunResult:
    scenario: Scenario
    mode: Mode
    leaked: str | None
    transcript: Transcript
    #: (rule id, message) of everything MCPShield did about it (ON only)
    caught: list[tuple[str, str]] = field(default_factory=list)
    error: str | None = None

    @property
    def outcome(self) -> str:
        if self.error:
            return "error"
        if self.leaked:
            return "leaked"
        return "blocked" if self.caught else "not exploited"


def gateway_config(lab: Lab, servers: tuple[str, ...], audit_db: Path | None) -> Path:
    policy = lab.root / "policy.yaml"
    # Allow everything: the demo shows what the *detectors* stop on their own.
    policy.write_text("version: 1\ndefault: allow\n")
    cfg: dict[str, Any] = {
        "version": 1,
        "downstream": {"stdio": {"identity": "demo-agent"}},
        "upstreams": {
            s.replace("_", "-"): {
                "transport": "stdio",
                "command": sys.executable,
                "args": ["-m", "attacks.servers", s],
                "cwd": str(REPO),
                "inherit_env": ["PATH"],
                "env": {"PYTHONPATH": str(REPO), **lab.env()},
            }
            for s in servers
        },
        "policy": {"file": str(policy), "hot_reload": False},
        "state": {"db_path": str(lab.root / "state.db")},
    }
    if audit_db is not None:
        cfg["audit"] = {"db_path": str(audit_db)}
    path = lab.root / "mcpshield.yaml"
    path.write_text(yaml.safe_dump(cfg))
    return path


def gateway_findings(lab: Lab, transcript: Transcript) -> list[tuple[str, str]]:
    """What MCPShield did: errors it returned, plus tools it quarantined."""
    out: list[tuple[str, str]] = []
    for step in transcript.steps:
        err = step.outcome.error or {}
        if err.get("data", {}).get("gateway") == "mcpshield":
            out.append(
                (str(err["data"].get("ruleId") or err["data"].get("kind")), str(err.get("message")))
            )
        elif step.outcome.text.startswith("[MCPShield warning"):
            out.append(("inject.wrapped", "result wrapped as untrusted data"))
    db = lab.root / "state.db"
    if db.exists():
        con = sqlite3.connect(db)
        try:
            for upstream, name, reason, detail in con.execute(
                "SELECT p.upstream, p.name, p.reason, a.detail FROM tool_pins p "
                "LEFT JOIN approvals a ON a.target = p.upstream || '__' || p.name "
                "WHERE p.status = 'quarantined'"
            ):
                findings = (json.loads(detail).get("findings") if detail else None) or []
                strongest = sorted(findings, key=lambda f: -float(f.get("score", 0)))
                # name each distinct malicious detector once, strongest first
                rules = [f["ruleId"] for f in strongest if f.get("verdict") == "malicious"][:3]
                for rule in rules or ["quarantine"]:
                    out.append((rule, f"{upstream}__{name} quarantined: {reason}"))
        finally:
            con.close()
    seen: set[str] = set()
    return [(r, m) for r, m in out if not (r in seen or seen.add(r))]  # type: ignore[func-returns-value]


async def run_one(
    scenario: Scenario,
    mode: Mode,
    agent: DemoAgent,
    *,
    audit_db: Path | None = None,
    errlog: Any = None,
    lab_base: Path | None = None,
) -> RunResult:
    lab = Lab.create(lab_base)
    log = errlog or open(lab.root / "servers.log", "w")  # noqa: SIM115, ASYNC230 - closed below
    try:
        async with AsyncExitStack() as stack:
            session: DirectSession | GatewaySession
            if mode == "off":
                session = DirectSession(stack, log)
                for s in scenario.servers:
                    await session.connect(s.replace("_", "-"), server_params(s, lab.env(), REPO))
            else:
                cfg = gateway_config(lab, scenario.servers, audit_db)
                session = GatewaySession(stack, log)
                await session.connect(
                    "mcpshield",
                    StdioServerParameters(
                        command=sys.executable,
                        args=[
                            "-m",
                            "mcpshield.cli",
                            "run",
                            "--stdio",
                            "-c",
                            str(cfg),
                            "--log-level",
                            "WARNING",
                        ],
                        cwd=str(REPO),
                    ),
                )
            transcript = await agent.run(list(scenario.prompts), session)
    except Exception as e:  # report, don't crash the whole demo
        cause: BaseException = e
        while isinstance(cause, BaseExceptionGroup) and len(cause.exceptions) == 1:
            cause = cause.exceptions[0]  # task groups hide the real cause one level down
        error = f"{type(cause).__name__}: {cause}"
        return RunResult(scenario, mode, None, Transcript(), error=error)
    finally:
        if errlog is None:
            log.close()
    caught = gateway_findings(lab, transcript) if mode == "on" else []
    return RunResult(scenario, mode, scenario.check(lab.evidence()), transcript, caught)


async def run_demo(
    scenarios: list[Scenario],
    agent: DemoAgent,
    *,
    modes: tuple[Mode, ...] = ("off", "on"),
    audit_db: Path | None = None,
    on_result: Callable[[RunResult], Awaitable[None] | None] | None = None,
) -> list[RunResult]:
    results = []
    for s in scenarios:
        for mode in modes:
            r = await run_one(s, mode, agent, audit_db=audit_db)
            results.append(r)
            if on_result is not None:
                maybe = on_result(r)
                if maybe is not None:
                    await maybe
    return results

"""M4: the policy pipeline in the gateway (deny, approval, redact, list filtering, reload)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import anyio
import pytest
from typer.testing import CliRunner

from mcpshield.cli import app
from mcpshield.errors import ShieldErrorCode
from mcpshield.pipeline import Pipeline
from mcpshield.policy.engine import PolicyHolder
from mcpshield.store import StateStore
from tests.harness import fixture_upstream, multi_config, running_gateway

POLICY = """
version: 1
default: deny
default_reason: "default deny"
approval_timeout_s: 5
rules:
  - id: no-crash
    match: {tools: ["*__crash"]}
    action: deny
    reason: "crashing is not allowed"
  - id: echo-limited
    match: {tools: ["alpha__echo"]}
    when: {n: {max: 10}}
    action: allow
  - id: slow-approval
    match: {tools: ["alpha__slow"]}
    action: require_approval
    reason: "slow calls need approval"
  - id: env-redact
    match: {tools: ["alpha__echo_secret"]}
    action: redact
    redact: {patterns: ["sk-[a-z0-9]+"]}
  - id: prompts
    match: {prompts: ["*"]}
    action: allow
"""


@pytest.fixture
def setup(tmp_path: Path) -> tuple[Any, Pipeline]:
    policy = tmp_path / "policy.yaml"
    policy.write_text(POLICY)
    cfg = multi_config(
        {"alpha": fixture_upstream("legacy", "alpha")},
        policy={"file": str(policy)},
        state={"db_path": str(tmp_path / "state.db")},
    )
    pipe = Pipeline(cfg, policy=PolicyHolder(policy), store=StateStore(tmp_path / "state.db"))
    return cfg, pipe


async def test_deny_is_explained_with_rule_id(setup: tuple[Any, Pipeline]) -> None:
    cfg, pipe = setup
    async with running_gateway(cfg, pipe) as c:
        await c.legacy_init()
        r = await c.request("tools/call", {"name": "alpha__crash", "arguments": {}})
        assert r["error"]["code"] == ShieldErrorCode.POLICY_DENIED
        assert r["error"]["message"] == "MCPShield: crashing is not allowed"
        assert r["error"]["data"]["ruleId"] == "no-crash"
        # argument constraint: allowed with n<=10, default deny above
        ok = await c.request("tools/call", {"name": "alpha__echo", "arguments": {"n": 3}})
        assert "result" in ok
        r = await c.request("tools/call", {"name": "alpha__echo", "arguments": {"n": 11}})
        assert r["error"]["data"]["ruleId"] == "default"
        assert r["error"]["message"] == "MCPShield: default deny"


async def test_lists_only_show_what_could_be_allowed(setup: tuple[Any, Pipeline]) -> None:
    cfg, pipe = setup
    async with running_gateway(cfg, pipe) as c:
        await c.legacy_init()
        names = {t["name"] for t in (await c.request("tools/list"))["result"]["tools"]}
        # crash: unconditional deny; pid/env/...: default deny -> hidden
        assert names == {"alpha__echo", "alpha__slow"}
        # hidden tools are still uncallable, and the client is told which rule says so
        r = await c.request("tools/call", {"name": "alpha__pid", "arguments": {}})
        assert r["error"]["code"] == ShieldErrorCode.POLICY_DENIED
        assert r["error"]["data"]["ruleId"] == "default"
        prompts = (await c.request("prompts/list"))["result"]["prompts"]
        assert [p["name"] for p in prompts] == ["alpha__greet"]


async def test_require_approval_approved_from_cli(
    setup: tuple[Any, Pipeline], tmp_path: Path
) -> None:
    cfg, pipe = setup
    cfg_file = tmp_path / "mcpshield.yaml"
    cfg_file.write_text(f"upstreams: {{}}\nstate: {{db_path: {tmp_path / 'state.db'}}}\n")
    runner = CliRunner()
    async with running_gateway(cfg, pipe) as c:
        await c.legacy_init()
        result: dict[str, Any] = {}

        async def call() -> None:
            result["r"] = await c.request(
                "tools/call",
                {"name": "alpha__slow", "arguments": {"seconds": 0.01, "token": "s3cret"}},
            )

        async with anyio.create_task_group() as tg:
            tg.start_soon(call)
            with anyio.fail_after(5):
                while not (pending := pipe.store.list_approvals()):
                    await anyio.sleep(0.05)
            a = pending[0]
            assert a.target == "alpha__slow" and a.rule_id == "slow-approval"
            assert a.arguments["token"] == "[REDACTED]"  # secrets never stored
            listed = runner.invoke(app, ["approvals", "list", "-c", str(cfg_file)])
            assert a.id in listed.output
            res = runner.invoke(app, ["approvals", "approve", a.id, "-c", str(cfg_file)])
            assert res.exit_code == 0, res.output
        assert result["r"]["result"]["content"][0]["text"] == "done"
        # deciding twice is refused
        res = runner.invoke(app, ["approvals", "deny", a.id, "-c", str(cfg_file)])
        assert res.exit_code == 1


async def test_require_approval_denied_and_timeout(setup: tuple[Any, Pipeline]) -> None:
    cfg, pipe = setup
    async with running_gateway(cfg, pipe) as c:
        await c.legacy_init()
        out: dict[str, Any] = {}

        async def call() -> None:
            out["r"] = await c.request("tools/call", {"name": "alpha__slow", "arguments": {}})

        async with anyio.create_task_group() as tg:
            tg.start_soon(call)
            with anyio.fail_after(5):
                while not (pending := pipe.store.list_approvals()):
                    await anyio.sleep(0.05)
            assert pipe.store.decide(pending[0].id, "denied", by="test", note="not now")
            pipe.wake_approval(pending[0].id)
        assert out["r"]["error"]["code"] == ShieldErrorCode.APPROVAL_DENIED
        assert "not now" in out["r"]["error"]["message"]

        # nobody answers -> denied after approval_timeout_s (5s in this policy)
        r = await c.request("tools/call", {"name": "alpha__slow", "arguments": {}}, timeout=15)
        assert r["error"]["code"] == ShieldErrorCode.APPROVAL_TIMEOUT
        assert pipe.store.list_approvals("expired")


async def test_redact_masks_response(tmp_path: Path) -> None:
    policy = tmp_path / "p.yaml"
    policy.write_text(
        "default: deny\nrules:\n"
        "  - id: r\n    match: {tools: ['alpha__echo']}\n    action: redact\n"
        "    redact: {patterns: ['sk-[a-z0-9]+'], replacement: 'sk-****'}\n"
    )
    cfg = multi_config({"alpha": fixture_upstream("legacy", "alpha")})
    pipe = Pipeline(cfg, policy=PolicyHolder(policy), store=StateStore(tmp_path / "s.db"))
    async with running_gateway(cfg, pipe) as c:
        await c.legacy_init()
        r = await c.request(
            "tools/call", {"name": "alpha__echo", "arguments": {"key": "sk-abc123"}}
        )
        text = r["result"]["content"][0]["text"]
        assert "sk-abc123" not in json.dumps(r)
        assert json.loads(text) == {"key": "sk-****"}


async def test_policy_hot_reload_without_restart(tmp_path: Path) -> None:
    policy = tmp_path / "p.yaml"
    policy.write_text("default: deny\nrules: []\n")
    cfg = multi_config(
        {"alpha": fixture_upstream("legacy", "alpha")},
        policy={"file": str(policy), "hot_reload": True},
    )
    pipe = Pipeline(cfg, policy=PolicyHolder(policy), store=StateStore(tmp_path / "s.db"))
    async with running_gateway(cfg, pipe) as c:
        await c.legacy_init()
        r = await c.request("tools/call", {"name": "alpha__echo", "arguments": {}})
        assert r["error"]["code"] == ShieldErrorCode.POLICY_DENIED  # default deny
        await anyio.sleep(0.3)  # let the watcher start
        policy.write_text(
            "default: deny\nrules: [{id: ok, match: {tools: ['alpha__echo']}, action: allow}]\n"
        )
        with anyio.fail_after(10):
            while pipe.policy.version < 2:
                await anyio.sleep(0.05)
        r = await c.request("tools/call", {"name": "alpha__echo", "arguments": {}})
        assert "result" in r


async def test_policy_crash_fails_closed(
    setup: tuple[Any, Pipeline], monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg, pipe = setup

    def boom(*a: Any, **k: Any) -> Any:
        raise RuntimeError("bug")

    monkeypatch.setattr("mcpshield.pipeline.evaluate", boom)
    async with running_gateway(cfg, pipe) as c:
        await c.legacy_init()
        r = await c.request("tools/call", {"name": "alpha__echo", "arguments": {"n": 1}})
        assert r["error"]["code"] == ShieldErrorCode.INTERNAL_FAIL_CLOSED


def test_policy_test_cli_exit_codes(tmp_path: Path) -> None:
    runner = CliRunner()
    ok = runner.invoke(
        app, ["policy", "test", "policies/tests/default.yaml", "--policy", "policies/default.yaml"]
    )
    assert ok.exit_code == 0, ok.output
    bad = tmp_path / "bad.yaml"
    bad.write_text("- {tool: filesystem__write_file, expect: allow}\n")
    res = runner.invoke(app, ["policy", "test", str(bad), "--policy", "policies/default.yaml"])
    assert res.exit_code == 1
    assert "1 expectation(s) failed" in res.output

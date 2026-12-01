"""End-to-end: the real `mcpshield run --stdio` process, launched like an MCP client would."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

FIXTURE = Path(__file__).parent / "fixtures" / "raw_server.py"


@pytest.fixture
def gateway_config(tmp_path: Path) -> Path:
    cfg = tmp_path / "gw.yaml"
    (tmp_path / "allow.yaml").write_text("default: allow\n")
    cfg.write_text(
        "policy: {file: allow.yaml}\n"
        f"state: {{db_path: {tmp_path / 'state.db'}}}\n"
        "upstreams:\n"
        "  fx:\n"
        "    transport: stdio\n"
        f"    command: {sys.executable}\n"
        f"    args: [{json.dumps(str(FIXTURE))}, legacy]\n"
        "    inherit_env: [PATH]\n"
    )
    return cfg


def _start(cfg: Path) -> subprocess.Popen[str]:
    return subprocess.Popen(
        [sys.executable, "-m", "mcpshield.cli", "run", "--stdio", "-c", str(cfg)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def _rpc(p: subprocess.Popen[str], msg: dict[str, object]) -> dict[str, object]:
    assert p.stdin is not None and p.stdout is not None
    p.stdin.write(json.dumps(msg) + "\n")
    p.stdin.flush()
    line = p.stdout.readline()
    result: dict[str, object] = json.loads(line)
    return result


def _fixture_pids() -> set[int]:
    out = subprocess.run(["pgrep", "-f", str(FIXTURE)], capture_output=True, text=True)
    return {int(x) for x in out.stdout.split()}


def _init_and_call(p: subprocess.Popen[str]) -> None:
    _rpc(
        p,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {}},
        },
    )
    resp = _rpc(
        p,
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "fx__echo", "arguments": {}},
        },
    )
    assert "result" in resp


@pytest.mark.parametrize("how", ["sigint", "sigterm", "stdin_eof"])
def test_gateway_exits_promptly_and_reaps_upstreams(gateway_config: Path, how: str) -> None:
    before = _fixture_pids()
    p = _start(gateway_config)
    try:
        _init_and_call(p)
        assert _fixture_pids() - before, "upstream fixture should be running"
        start = time.monotonic()
        if how == "sigint":
            p.send_signal(signal.SIGINT)
        elif how == "sigterm":
            p.send_signal(signal.SIGTERM)
        else:
            assert p.stdin is not None
            p.stdin.close()
        p.wait(timeout=8)
        assert time.monotonic() - start < 5
        assert p.returncode == 0
        time.sleep(0.3)
        assert not (_fixture_pids() - before), "upstream process leaked"
    finally:
        if p.poll() is None:
            os.kill(p.pid, signal.SIGKILL)

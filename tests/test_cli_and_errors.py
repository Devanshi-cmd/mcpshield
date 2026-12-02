from __future__ import annotations

import re
from pathlib import Path

from typer.testing import CliRunner

from mcpshield.auth.api_keys import generate_api_key, hash_api_key, verify_api_key
from mcpshield.cli import app
from mcpshield.errors import ShieldError, ShieldErrorCode

REPO = Path(__file__).resolve().parent.parent
runner = CliRunner()


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "2026-07-28" in result.stdout


def test_config_check_example() -> None:
    result = runner.invoke(app, ["config", "check", "-c", str(REPO / "mcpshield.example.yaml")])
    assert result.exit_code == 0, result.output
    # the rich table may be cropped at the runner's 80-column width
    assert "is valid" in result.stdout
    assert "filesystem" in result.stdout


def test_config_check_invalid(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("upstreams: {Bad: {transport: stdio, command: x}}\n")
    result = runner.invoke(app, ["config", "check", "-c", str(bad)])
    assert result.exit_code == 1


def test_demo_without_api_key_exits_2() -> None:
    result = runner.invoke(app, ["demo"], env={"ANTHROPIC_API_KEY": ""})
    assert result.exit_code == 2
    assert "ANTHROPIC_API_KEY" in result.output


def test_keys_new_prints_key_once_and_hash() -> None:
    result = runner.invoke(app, ["keys", "new", "--identity", "ci-bot"])
    assert result.exit_code == 0
    key = re.search(r"msk_[A-Za-z0-9_-]+", result.stdout)
    assert key is not None
    assert hash_api_key(key.group(0)) in result.output


def test_api_key_roundtrip() -> None:
    key = generate_api_key()
    assert key.startswith("msk_")
    assert len(key) > 40
    assert verify_api_key(key, hash_api_key(key))
    assert not verify_api_key(key + "x", hash_api_key(key))


def test_error_codes_outside_reserved_jsonrpc_range() -> None:
    for code in ShieldErrorCode:
        assert not (-32768 <= code <= -32000), code


def test_shield_error_shape() -> None:
    e = ShieldError(ShieldErrorCode.POLICY_DENIED, "writes are blocked", rule_id="no-writes")
    err = e.to_jsonrpc_error()
    assert err["code"] == -31001
    assert err["message"] == "MCPShield: writes are blocked"
    assert err["data"] == {"gateway": "mcpshield", "kind": "policy_denied", "ruleId": "no-writes"}

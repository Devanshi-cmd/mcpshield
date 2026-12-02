from __future__ import annotations

from pathlib import Path

import pytest

from mcpshield.config import (
    ConfigError,
    HttpUpstream,
    StdioUpstream,
    load_config,
    parse_config,
)

REPO = Path(__file__).resolve().parent.parent


def test_example_config_is_valid() -> None:
    cfg = load_config(REPO / "mcpshield.example.yaml", environ={})
    assert "filesystem" in cfg.upstreams
    fs = cfg.upstreams["filesystem"]
    assert isinstance(fs, StdioUpstream)
    # relative paths resolve against the config file's directory
    assert cfg.audit.db_path == (REPO / ".mcpshield/audit.db").resolve()
    assert cfg.policy.file == (REPO / "policies/default.yaml").resolve()


def test_defaults_are_safe() -> None:
    cfg = parse_config({})
    assert cfg.downstream.http.enabled is False
    assert cfg.downstream.http.host == "127.0.0.1"
    assert cfg.llm.enabled is False
    assert cfg.audit.payloads == "metadata"


def test_unknown_keys_are_rejected() -> None:
    with pytest.raises(ConfigError, match="alowed_origins"):
        parse_config({"downstream": {"http": {"alowed_origins": []}}})


@pytest.mark.parametrize("name", ["GitHub", "has__sep", "has_underscore", "9lives", "", "x" * 33])
def test_bad_upstream_names_rejected(name: str) -> None:
    with pytest.raises(ConfigError, match="upstream name"):
        parse_config({"upstreams": {name: {"transport": "stdio", "command": "x"}}})


def test_secret_env_expansion_and_masking() -> None:
    cfg = parse_config(
        {
            "upstreams": {
                "gh": {
                    "transport": "http",
                    "url": "https://example.com/mcp",
                    "headers": {"Authorization": "Bearer ${GH_TOKEN}"},
                }
            }
        },
        environ={"GH_TOKEN": "ghp_supersecretvalue123"},
    )
    up = cfg.upstreams["gh"]
    assert isinstance(up, HttpUpstream)
    assert up.headers["Authorization"].get_secret_value() == "Bearer ghp_supersecretvalue123"
    # never leaks through repr/str/model dumps
    assert "ghp_supersecretvalue123" not in repr(cfg)
    assert "ghp_supersecretvalue123" not in str(cfg.model_dump())
    assert "ghp_supersecretvalue123" not in cfg.model_dump_json()


def test_missing_env_var_names_variable_not_value() -> None:
    with pytest.raises(ConfigError, match=r"\$\{NOPE\} is not set"):
        parse_config(
            {"upstreams": {"a": {"transport": "stdio", "command": "x", "env": {"T": "${NOPE}"}}}},
            environ={},
        )


def test_validation_error_does_not_echo_secret_input() -> None:
    # An invalid value in a secret-bearing section must not be echoed back.
    with pytest.raises(ConfigError) as exc:
        parse_config(
            {
                "upstreams": {
                    "a": {"transport": "stdio", "command": "x", "env": {"bad name": "s3cr3t-value"}}
                }
            },
            environ={},
        )
    assert "s3cr3t-value" not in str(exc.value)


def test_child_environment_is_minimal() -> None:
    cfg = parse_config(
        {
            "upstreams": {
                "a": {
                    "transport": "stdio",
                    "command": "x",
                    "inherit_env": ["PATH"],
                    "env": {"TOKEN": "${GW_TOKEN}"},
                }
            }
        },
        environ={"GW_TOKEN": "tok"},
    )
    up = cfg.upstreams["a"]
    assert isinstance(up, StdioUpstream)
    child = up.child_environment(
        {"PATH": "/bin", "AWS_SECRET_ACCESS_KEY": "nope", "GW_TOKEN": "tok"}
    )
    assert child == {"PATH": "/bin", "TOKEN": "tok"}


def test_api_key_hash_must_be_hex() -> None:
    with pytest.raises(ConfigError, match="key_sha256"):
        parse_config({"auth": {"api_keys": [{"id": "a", "identity": "a", "key_sha256": "plain"}]}})


def test_duplicate_api_key_ids_rejected() -> None:
    entry = {"id": "a", "identity": "a", "key_sha256": "0" * 64}
    with pytest.raises(ConfigError, match="unique"):
        parse_config({"auth": {"api_keys": [entry, entry]}})


def test_missing_file() -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_config(REPO / "does-not-exist.yaml")


def test_stdio_upstream_cwd_resolves_against_config_dir(tmp_path: Path) -> None:
    cfg_file = tmp_path / "gw.yaml"
    cfg_file.write_text(
        "upstreams:\n"
        "  a: {transport: stdio, command: x}\n"
        "  b: {transport: stdio, command: x, cwd: sub}\n"
    )
    cfg = load_config(cfg_file, environ={})
    a, b = cfg.upstreams["a"], cfg.upstreams["b"]
    assert isinstance(a, StdioUpstream) and isinstance(b, StdioUpstream)
    assert a.cwd == tmp_path.resolve()
    assert b.cwd == (tmp_path / "sub").resolve()


def test_dashboard_token_expands_from_environment() -> None:
    cfg = parse_config({"dashboard": {"token": "${DASH_TOKEN}"}}, environ={"DASH_TOKEN": "s3cret"})
    assert cfg.dashboard.token is not None
    assert cfg.dashboard.token.get_secret_value() == "s3cret"
    assert "s3cret" not in repr(cfg.dashboard)

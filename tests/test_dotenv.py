from __future__ import annotations

from pathlib import Path

from mcpshield.dotenv import load, parse


def test_parse_formats() -> None:
    text = "# c\nA=1\nexport B = 'two words'\nC=\"x # y\"\nD=val # note\nE=\nbad line\n"
    assert parse(text) == {"A": "1", "B": "two words", "C": "x # y", "D": "val", "E": ""}


def test_load_keeps_real_env_and_skips_empty(tmp_path: Path) -> None:
    f = tmp_path / ".env"
    f.write_text("ANTHROPIC_API_KEY=\nTOKEN=from-file\nKEEP=from-file\n")
    env = {"KEEP": "from-shell"}
    assert load(f, env) == ["TOKEN"]
    assert env == {"KEEP": "from-shell", "TOKEN": "from-file"}
    assert load(tmp_path / "missing", env) == []

"""M4: policy schema and evaluation semantics."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from mcpshield.policy.engine import (
    PolicyError,
    PolicyHolder,
    PolicyRequest,
    evaluate,
    glob_match,
    normalise_path,
    parse_policy,
    visible,
)


def pol(rules: list[dict[str, Any]], default: str = "deny", **kw: Any) -> Any:
    return parse_policy({"default": default, "rules": rules, **kw})


def req(target: str = "fs__read", args: dict[str, Any] | None = None, **kw: Any) -> PolicyRequest:
    base: dict[str, Any] = {
        "identity": "alice",
        "method": "tools/call",
        "upstream": target.split("__")[0],
        "target": target,
        "arguments": args or {},
    }
    base.update(kw)
    return PolicyRequest(**base)


def test_default_is_required_and_rules_validated() -> None:
    with pytest.raises(PolicyError, match="default"):
        parse_policy({"rules": []})
    with pytest.raises(PolicyError, match="duplicate rule id"):
        pol([{"id": "a", "action": "allow"}, {"id": "a", "action": "deny"}])
    with pytest.raises(PolicyError, match="invalid regular expression"):
        pol([{"id": "a", "action": "allow", "when": {"x": {"regex": "("}}}])
    with pytest.raises(PolicyError, match="redact"):
        pol([{"id": "a", "action": "redact"}])
    with pytest.raises(PolicyError, match="Extra inputs"):
        pol([{"id": "a", "action": "allow", "mtach": {}}])  # typo is an error, not ignored
    with pytest.raises(PolicyError, match="time zone"):
        pol([{"id": "a", "action": "allow", "time": {"tz": "Mars/Base"}}])


def test_first_match_wins_and_default_applies() -> None:
    p = pol(
        [
            {
                "id": "deny-del",
                "match": {"tools": ["*__delete_*"]},
                "action": "deny",
                "reason": "no",
            },
            {"id": "allow-fs", "match": {"upstreams": ["fs"]}, "action": "allow"},
        ]
    )
    assert evaluate(p, req("fs__delete_file")).rule_id == "deny-del"
    d = evaluate(p, req("fs__read"))
    assert (d.action, d.rule_id) == ("allow", "allow-fs")
    d = evaluate(p, req("gh__issue"))
    assert (d.action, d.rule_id, d.rule_label) == ("deny", None, "default")
    assert evaluate(pol([], default="allow"), req()).action == "allow"


def test_identity_and_kind_selectors() -> None:
    p = pol([{"id": "bots", "match": {"identities": ["ci-*"], "tools": ["*"]}, "action": "allow"}])
    assert evaluate(p, req(identity="ci-bot")).action == "allow"
    assert evaluate(p, req(identity="alice")).action == "deny"
    # a rule naming tools does not apply to prompts or resources
    assert evaluate(p, req(identity="ci-x", method="prompts/get")).action == "deny"
    any_kind = pol([{"id": "all", "match": {"upstreams": ["fs"]}, "action": "allow"}])
    assert (
        evaluate(any_kind, req(method="resources/read", target="file:///x", upstream="fs")).action
        == "allow"
    )


@pytest.mark.parametrize(
    ("pattern", "value", "ok"),
    [
        ("/home/*/x", "/home/me/x", True),
        ("/home/*/x", "/home/a/b/x", False),
        ("/home/**", "/home/a/b/x", True),
        ("/**/sandbox/**", "/srv/app/sandbox/a.txt", True),
        ("/**/sandbox/**", "/sandbox/a.txt", True),
        ("*__read_*", "fs__read_file", True),
        ("file?.txt", "file1.txt", True),
        ("[ab]*", "beta", True),
        ("[!ab]*", "beta", False),
    ],
)
def test_glob(pattern: str, value: str, ok: bool) -> None:
    assert glob_match(pattern, value) is ok


def test_path_normalisation_blocks_traversal() -> None:
    assert normalise_path("/a/b/../../etc/passwd") == "/etc/passwd"
    assert normalise_path("//a//b/./c") == "/a/b/c"
    assert normalise_path("relative/x") is None
    assert normalise_path("/a\x00b") is None
    p = pol([{"id": "a", "when": {"path": {"path": "/home/me/projects/**"}}, "action": "allow"}])
    assert evaluate(p, req(args={"path": "/home/me/projects/x.py"})).action == "allow"
    assert evaluate(p, req(args={"path": "/home/me/projects/../../../etc/passwd"})).action == "deny"
    assert evaluate(p, req(args={"path": "~/projects/x"})).action == "deny"


def test_argument_constraints() -> None:
    p = pol(
        [
            {
                "id": "q",
                "when": {
                    "sql": {"not_regex": r"(?i)\b(drop|delete|truncate)\b"},
                    "limit": {"min": 1, "max": 100},
                    "mode": {"in": ["read", "list"]},
                    "opts.depth": {"max": 3},
                    "tag": {"exists": False},
                    "name": {"glob": "report-*", "max_length": 20},
                },
                "action": "allow",
            }
        ]
    )
    good = {"sql": "select 1", "limit": 5, "mode": "read", "opts": {"depth": 2}, "name": "report-1"}
    assert evaluate(p, req(args=good)).action == "allow"
    for bad in (
        {"sql": "DROP table x"},
        {"limit": 0},
        {"limit": 101},
        {"limit": True},  # bool is not a number
        {"limit": "5"},
        {"mode": "write"},
        {"opts": {"depth": 9}},
        {"tag": "x"},
        {"name": "report-" + "x" * 30},
        {"name": "other"},
    ):
        d = evaluate(p, req(args={**good, **bad}), explain=True)
        assert d.action == "deny", bad
        assert "constraint" in d.trace[0]
    missing = dict(good)
    del missing["limit"]
    assert evaluate(p, req(args=missing)).action == "deny"  # missing fails constraints


def test_list_values_must_all_satisfy() -> None:
    p = pol([{"id": "a", "when": {"paths": {"path": "/ok/**"}}, "action": "allow"}])
    assert evaluate(p, req(args={"paths": ["/ok/a", "/ok/b"]})).action == "allow"
    assert evaluate(p, req(args={"paths": ["/ok/a", "/etc/x"]})).action == "deny"
    assert evaluate(p, req(args={"paths": []})).action == "deny"


def test_time_windows() -> None:
    p = pol(
        [
            {
                "id": "office",
                "time": {
                    "days": ["mon", "tue", "wed", "thu", "fri"],
                    "between": ["09:00", "17:00"],
                    "tz": "Europe/Berlin",
                },
                "action": "allow",
            },
            {
                "id": "night",
                "match": {"identities": ["ops"]},
                "time": {"between": ["22:00", "06:00"]},
                "action": "allow",
            },
        ]
    )
    wed_10_berlin = datetime.fromisoformat("2026-12-02T09:00:00+00:00")  # 10:00 in Berlin
    assert evaluate(p, req(now=wed_10_berlin)).action == "allow"
    wed_18_berlin = datetime.fromisoformat("2026-12-02T17:30:00+00:00")
    assert evaluate(p, req(now=wed_18_berlin)).action == "deny"
    sat = datetime.fromisoformat("2026-12-05T09:00:00+00:00")
    assert evaluate(p, req(now=sat)).action == "deny"
    assert (
        evaluate(
            p, req(identity="ops", now=datetime.fromisoformat("2026-12-05T23:30:00+00:00"))
        ).action
        == "allow"
    )
    assert (
        evaluate(
            p, req(identity="ops", now=datetime.fromisoformat("2026-12-05T12:00:00+00:00"))
        ).action
        == "deny"
    )


def test_visibility_for_lists() -> None:
    p = pol(
        [
            {"id": "no-del", "match": {"tools": ["*__delete_*"]}, "action": "deny"},
            {
                "id": "cond",
                "match": {"tools": ["fs__read"]},
                "when": {"p": {"exists": True}},
                "action": "allow",
            },
            {
                "id": "cond-deny",
                "match": {"tools": ["fs__write"]},
                "when": {"p": {"exists": True}},
                "action": "deny",
            },
        ]
    )
    assert not visible(p, "alice", "tools/call", "fs", "fs__delete_x")  # unconditional deny
    assert visible(p, "alice", "tools/call", "fs", "fs__read")  # could be allowed
    # a conditional deny is not certain, so the tool stays listed (calls are still checked)
    assert visible(p, "alice", "tools/call", "fs", "fs__write")
    assert not visible(p, "alice", "tools/call", "gh", "gh__x")  # nothing applies, default deny


def test_reload_keeps_last_good_policy(tmp_path: Path) -> None:
    f = tmp_path / "p.yaml"
    f.write_text("default: deny\nrules: [{id: a, action: allow}]\n")
    holder = PolicyHolder(f)
    assert evaluate(holder.policy, req()).action == "allow"
    f.write_text("default: deny\nrules: [{id: a, action: nonsense}]\n")
    assert holder.reload() is False
    assert evaluate(holder.policy, req()).action == "allow"
    f.write_text("default: deny\nrules: []\n")
    assert holder.reload() is True
    assert evaluate(holder.policy, req()).action == "deny"
    with pytest.raises(PolicyError, match="not found"):
        PolicyHolder(tmp_path / "missing.yaml")

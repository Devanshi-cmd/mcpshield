"""Policy file schema (``policies/*.yaml``), validated with Pydantic.

Semantics, in one paragraph: rules are evaluated **top to bottom and the
first rule that matches decides** (like a firewall). A rule matches when its
``match`` selectors, its argument constraints (``when``) and its optional
time window all hold. If no rule matches, ``default`` decides, and the file
must say what the default is (``deny`` is the recommended value).
"""

from __future__ import annotations

import re
from datetime import time as dtime
from typing import Annotated, Any, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Action = Literal["allow", "deny", "require_approval", "redact"]
Day = Literal["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
Method = Literal["tools/call", "prompts/get", "resources/read"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)


def _compile(pattern: str, where: str) -> str:
    try:
        re.compile(pattern)
    except re.error as e:
        raise ValueError(f"{where}: invalid regular expression: {e}") from None
    return pattern


class ArgConstraint(_Strict):
    """Conditions on one argument. All given conditions must hold.

    A *missing* argument fails every condition except ``exists: false``, so an
    ``allow`` rule with constraints never matches a request that omits them.
    For a list value, every element must satisfy the condition.
    """

    exists: bool | None = None
    equals: Any = None
    in_: tuple[Any, ...] | None = Field(default=None, alias="in")
    not_in: tuple[Any, ...] | None = None
    #: Shell-style glob: ``*`` stays within one ``/`` segment, ``**`` crosses them.
    glob: str | None = None
    not_glob: str | None = None
    #: Like ``glob``, but the value is first normalised as a POSIX path
    #: (``..`` and ``//`` collapsed), and must be absolute, so
    #: ``/home/me/projects/../../etc/passwd`` does not match ``/home/me/projects/**``.
    path: str | None = None
    not_path: str | None = None
    regex: str | None = None
    not_regex: str | None = None
    min: float | None = None
    max: float | None = None
    max_length: int | None = Field(default=None, ge=0)

    @field_validator("regex", "not_regex")
    @classmethod
    def _valid_regex(cls, v: str | None) -> str | None:
        return _compile(v, "regex") if v is not None else None

    @model_validator(mode="after")
    def _not_empty(self) -> ArgConstraint:
        if not self.model_fields_set:
            raise ValueError("an argument constraint needs at least one condition")
        return self


class TimeWindow(_Strict):
    """Rule applies only on these days and/or between these times (local to ``tz``)."""

    days: tuple[Day, ...] | None = None
    between: tuple[dtime, dtime] | None = None
    tz: str = "UTC"

    @field_validator("tz")
    @classmethod
    def _valid_tz(cls, v: str) -> str:
        try:
            ZoneInfo(v)
        except (ZoneInfoNotFoundError, ValueError):
            raise ValueError(f"unknown time zone {v!r}") from None
        return v


class Match(_Strict):
    """Selectors (glob lists). An omitted selector matches anything.

    ``tools`` / ``prompts`` are matched against the *namespaced* names clients
    see (``filesystem__read_file``); ``resources`` against resource URIs. A
    rule naming only ``tools`` does not apply to prompts or resources.
    """

    identities: tuple[str, ...] | None = None
    upstreams: tuple[str, ...] | None = None
    tools: tuple[str, ...] | None = None
    prompts: tuple[str, ...] | None = None
    resources: tuple[str, ...] | None = None


class RedactSpec(_Strict):
    #: Regexes whose matches are masked in the upstream's response.
    patterns: tuple[str, ...] = ()
    #: Built-in detectors to mask with (``secrets`` = the DLP detector, M5).
    builtin: tuple[Literal["secrets"], ...] = ()
    replacement: str = "[REDACTED]"

    @field_validator("patterns")
    @classmethod
    def _valid(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        for p in v:
            _compile(p, "redact.patterns")
        return v


class Rule(_Strict):
    id: Annotated[str, Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.:-]+$")]
    description: str = ""
    match: Match = Match()
    #: Argument constraints, keyed by argument path (``options.mode`` for nesting).
    when: dict[str, ArgConstraint] = Field(default_factory=dict)
    time: TimeWindow | None = None
    action: Action
    #: Shown to the client on deny (and in approval prompts / audit).
    reason: str = ""
    redact: RedactSpec | None = None
    approval_timeout_s: float | None = Field(default=None, gt=0, le=86_400)

    @model_validator(mode="after")
    def _redact_needs_spec(self) -> Rule:
        if self.action == "redact" and (
            self.redact is None or not (self.redact.patterns or self.redact.builtin)
        ):
            raise ValueError(
                f"rule {self.id!r}: action 'redact' needs redact.patterns or redact.builtin"
            )
        return self


class Policy(_Strict):
    version: Literal[1] = 1
    #: What happens when no rule matches. Required: there is no implicit default.
    default: Literal["allow", "deny"]
    default_reason: str = "no policy rule allows this request"
    approval_timeout_s: float = Field(default=120.0, gt=0, le=86_400)
    rules: tuple[Rule, ...] = ()

    @model_validator(mode="after")
    def _unique_ids(self) -> Policy:
        seen: set[str] = set()
        for r in self.rules:
            if r.id in seen:
                raise ValueError(f"duplicate rule id {r.id!r}")
            seen.add(r.id)
        return self

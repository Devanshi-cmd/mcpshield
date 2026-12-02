"""Gateway configuration (``mcpshield.yaml``), validated with Pydantic.

Design notes:

* Every model uses ``extra="forbid"`` so a typo in a security setting
  (``alowed_origins``) is a load error, not a silently ignored key.
* Upstream credentials are only ever held as :class:`pydantic.SecretStr`, so
  they are masked in ``repr()``, logs and tracebacks. They can be written as
  ``${ENV_VAR}`` references, expanded from the *gateway's* environment at load
  time, so the YAML file itself can be committed without secrets.
* stdio upstreams get a clean environment: only ``inherit_env`` names plus the
  explicit ``env`` mapping are passed to the child process.
"""

from __future__ import annotations

import math
import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    ValidationInfo,
    field_validator,
    model_validator,
)

DEFAULT_CONFIG_PATH = Path("mcpshield.yaml")

#: Separator between upstream name and tool name in the aggregated namespace
#: (``github__create_issue``). Upstream names may not contain it.
NAMESPACE_SEPARATOR = "__"

_UPSTREAM_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
_ENV_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class ConfigError(Exception):
    """Raised when the configuration file cannot be loaded or is invalid."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _expand_secret(value: str, info: ValidationInfo, where: str) -> SecretStr:
    """Expand ``${VAR}`` references from the environment passed in the context.

    Error messages name the *variable*, never its value.
    """
    environ: Mapping[str, str] = (info.context or {}).get("environ", os.environ)

    def repl(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in environ:
            raise ValueError(f"{where}: environment variable ${{{name}}} is not set")
        return environ[name]

    return SecretStr(_ENV_REF_RE.sub(repl, value))


# --------------------------------------------------------------------------- limits


class Limits(_Strict):
    """Global safety limits. Every request has a timeout and a size cap."""

    max_message_bytes: int = Field(default=4 * 1024 * 1024, ge=1024, le=256 * 1024 * 1024)
    request_timeout_s: float = Field(default=60.0, gt=0, le=3600)
    connect_timeout_s: float = Field(default=20.0, gt=0, le=600)
    max_in_flight_per_client: int = Field(default=32, ge=1, le=10_000)
    #: Circuit breaker: after this many consecutive failures (failed starts or
    #: crashes) of one upstream for one client, stop retrying for a cool-down
    #: that doubles on each further failure (capped at 10 minutes).
    breaker_threshold: int = Field(default=3, ge=1, le=100)
    breaker_cooldown_s: float = Field(default=15.0, gt=0, le=600)
    #: How long a call parked by the cross-era bridge waits for the client's retry.
    parked_call_ttl_s: float = Field(default=300.0, gt=0, le=3600)
    #: Pagination guard when the gateway collects an upstream's full list.
    max_list_pages: int = Field(default=50, ge=1, le=1000)
    max_list_items: int = Field(default=5000, ge=1, le=100_000)


# --------------------------------------------------------------------------- downstream


class StdioDownstream(_Strict):
    enabled: bool = True
    #: stdio has no transport-level auth: whoever launched the process is this identity.
    identity: str = "local"


class HttpDownstream(_Strict):
    enabled: bool = False
    #: Bind to loopback by default (spec: local servers SHOULD bind to 127.0.0.1).
    host: str = "127.0.0.1"
    port: int = Field(default=8765, ge=1, le=65535)
    path: str = "/mcp"
    #: Allowed ``Origin`` header values (DNS-rebinding protection). Requests with
    #: no Origin (non-browser clients) are allowed; any other Origin gets 403.
    allowed_origins: tuple[str, ...] = ()

    @field_validator("path")
    @classmethod
    def _path_starts_with_slash(cls, v: str) -> str:
        if not v.startswith("/"):
            raise ValueError("path must start with '/'")
        return v


class DownstreamConfig(_Strict):
    stdio: StdioDownstream = StdioDownstream()
    http: HttpDownstream = HttpDownstream()


# --------------------------------------------------------------------------- auth


class ApiKeyEntry(_Strict):
    """An HTTP client API key. Only the SHA-256 of the key is stored.

    Keys are 256-bit random tokens (see ``mcpshield keys new``), so a fast hash
    is appropriate; a password KDF would only add latency to every request.
    """

    id: str = Field(min_length=1, max_length=64)
    identity: str = Field(min_length=1, max_length=128)
    key_sha256: str

    @field_validator("key_sha256")
    @classmethod
    def _is_hex_digest(cls, v: str) -> str:
        v = v.lower()
        if not _SHA256_HEX_RE.fullmatch(v):
            raise ValueError("key_sha256 must be a 64-character hex SHA-256 digest")
        return v


class OAuthConfig(_Strict):
    """OAuth 2.1 for HTTP clients (MCP authorization spec): the gateway is a
    *resource server*. It validates access tokens (JWTs) issued by your
    authorization server, and never forwards them upstream."""

    enabled: bool = False
    #: The authorization server (``iss`` must equal this).
    issuer: str = ""
    #: This gateway's resource URL; tokens must carry it in ``aud`` (RFC 8707).
    audience: str = ""
    #: JWKS location; default: discovered from the issuer's metadata.
    jwks_url: str | None = None
    #: Token claim used as the client identity in policies.
    identity_claim: str = "sub"
    required_scopes: tuple[str, ...] = ()
    algorithms: tuple[str, ...] = ("RS256", "ES256", "PS256", "EdDSA")
    leeway_s: float = Field(default=60.0, ge=0, le=600)

    @model_validator(mode="after")
    def _complete(self) -> OAuthConfig:
        if self.enabled and not (self.issuer and self.audience):
            raise ValueError("oauth.issuer and oauth.audience are required when oauth is enabled")
        return self


class AuthConfig(_Strict):
    api_keys: tuple[ApiKeyEntry, ...] = ()
    oauth: OAuthConfig = OAuthConfig()

    @model_validator(mode="after")
    def _unique_ids(self) -> AuthConfig:
        ids = [k.id for k in self.api_keys]
        if len(ids) != len(set(ids)):
            raise ValueError("api_keys ids must be unique")
        return self


# --------------------------------------------------------------------------- upstreams

Era = Literal["auto", "modern", "legacy"]


class _UpstreamBase(_Strict):
    enabled: bool = True
    #: Protocol era to use with this upstream. ``auto`` probes (server/discover)
    #: and falls back to the legacy initialize handshake.
    era: Era = "auto"
    #: Per-call timeout override (defaults to ``limits.request_timeout_s``).
    timeout_s: float | None = Field(default=None, gt=0, le=3600)
    #: Per-client upstream connections are closed after this much inactivity.
    idle_timeout_s: float = Field(default=600.0, gt=0)


class StdioUpstream(_UpstreamBase):
    transport: Literal["stdio"]
    command: str = Field(min_length=1)
    args: tuple[str, ...] = ()
    cwd: Path | None = None
    #: Names of gateway environment variables copied through unchanged.
    inherit_env: tuple[str, ...] = ("PATH", "HOME")
    #: Extra variables for the child. Values may use ``${GATEWAY_VAR}``.
    env: dict[str, SecretStr] = Field(default_factory=dict)

    @field_validator("inherit_env")
    @classmethod
    def _valid_names(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        for name in v:
            if not _ENV_NAME_RE.fullmatch(name):
                raise ValueError(f"invalid environment variable name: {name!r}")
        return v

    @field_validator("env", mode="before")
    @classmethod
    def _expand_env(cls, v: Any, info: ValidationInfo) -> Any:
        if not isinstance(v, dict):
            return v
        out: dict[str, SecretStr] = {}
        for key, raw in v.items():
            if not isinstance(key, str) or not _ENV_NAME_RE.fullmatch(key):
                raise ValueError(f"invalid environment variable name: {key!r}")
            out[key] = _expand_secret(str(raw), info, f"env.{key}")
        return out

    def child_environment(self, gateway_environ: Mapping[str, str] | None = None) -> dict[str, str]:
        """Build the minimal environment for the spawned upstream process."""
        source = os.environ if gateway_environ is None else gateway_environ
        child = {name: source[name] for name in self.inherit_env if name in source}
        child.update({k: s.get_secret_value() for k, s in self.env.items()})
        return child


class HttpUpstream(_UpstreamBase):
    transport: Literal["http"]
    url: str
    #: Extra HTTP headers (e.g. ``Authorization: Bearer ${GITHUB_TOKEN}``).
    headers: dict[str, SecretStr] = Field(default_factory=dict)

    @field_validator("url")
    @classmethod
    def _http_url(cls, v: str) -> str:
        if not (v.startswith("https://") or v.startswith("http://")):
            raise ValueError("url must be http:// or https://")
        return v

    @field_validator("headers", mode="before")
    @classmethod
    def _expand_headers(cls, v: Any, info: ValidationInfo) -> Any:
        if not isinstance(v, dict):
            return v
        return {str(k): _expand_secret(str(raw), info, f"headers.{k}") for k, raw in v.items()}


UpstreamConfig = Annotated[StdioUpstream | HttpUpstream, Field(discriminator="transport")]


# --------------------------------------------------------------------------- other sections


class PolicyConfig(_Strict):
    file: Path | None = None
    hot_reload: bool = True


class LLMConfig(_Strict):
    """Optional LLM second-opinion classifier. The gateway works fully without it."""

    enabled: bool = False
    model: str = "claude-haiku-5-5"
    cache_path: Path = Path(".mcpshield/llm_cache.db")


class AuditConfig(_Strict):
    db_path: Path = Path(".mcpshield/audit.db")
    #: ``metadata``: who/what/decision/latency only. ``full``: also the (redacted) payloads.
    payloads: Literal["metadata", "full"] = "metadata"


class PoisoningConfig(_Strict):
    #: A new tool whose definition scores at least this is quarantined.
    quarantine_at: Literal["suspicious", "malicious"] = "malicious"


class InjectionConfig(_Strict):
    #: What to do with a tool result that contains instructions for the model.
    on_malicious: Literal["block", "wrap", "flag"] = "block"
    on_suspicious: Literal["block", "wrap", "flag"] = "wrap"
    #: Remove terminal escape codes (ANSI colours, cursor moves, OSC 8 links)
    #: from tool results and listed definitions, so what the model reads and
    #: what a person sees in a terminal are the same text.
    strip_terminal_escapes: bool = True


class DlpConfig(_Strict):
    #: Secrets in tool arguments (data leaving to a server).
    arguments: Literal["block", "redact", "flag"] = "redact"
    #: Secrets in tool results (data coming back to the model).
    results: Literal["block", "redact", "flag"] = "redact"


class BehaviourConfig(_Strict):
    action: Literal["block", "flag"] = "block"
    window_s: float = Field(default=600.0, gt=0)
    window_calls: int = Field(default=20, ge=1)
    burst_calls: int = Field(default=30, ge=2)
    burst_window_s: float = Field(default=10.0, gt=0)


class DetectConfig(_Strict):
    enabled: bool = True
    #: Strict mode: every tool seen for the first time waits for approval.
    #: Otherwise first sight pins it (trust on first use) unless it is flagged.
    quarantine_new_tools: bool = False
    poisoning: PoisoningConfig = PoisoningConfig()
    injection: InjectionConfig = InjectionConfig()
    dlp: DlpConfig = DlpConfig()
    behaviour: BehaviourConfig = BehaviourConfig()


_RATE_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*/\s*(s|sec|second|m|min|minute|h|hour|d|day)\s*$")
_PERIOD_S = {"s": 1, "sec": 1, "second": 1, "m": 60, "min": 60, "minute": 60, "h": 3600,
             "hour": 3600, "d": 86400, "day": 86400}  # fmt: skip


class RateLimit(_Strict):
    """A token bucket. ``rate: "10/s"``, ``"100/m"``, ``"1000/h"``, ``"5000/d"``."""

    id: str = Field(min_length=1, max_length=64)
    #: client: one bucket per identity; upstream: per (identity, upstream);
    #: tool: per (identity, namespaced tool). ``shared`` drops the identity.
    scope: Literal["client", "upstream", "tool"]
    #: Glob on the identity / upstream name / namespaced tool name.
    match: str = "*"
    rate: str
    burst: int | None = Field(default=None, ge=1)
    shared: bool = False

    @field_validator("rate")
    @classmethod
    def _valid_rate(cls, v: str) -> str:
        if not _RATE_RE.match(v):
            raise ValueError("rate must look like '10/s', '100/m', '1000/h' or '5000/d'")
        return v

    @property
    def per_second(self) -> float:
        m = _RATE_RE.match(self.rate)
        assert m is not None
        return float(m.group(1)) / _PERIOD_S[m.group(2)]

    @property
    def capacity(self) -> int:
        """Bucket size: ``burst``, else one period's worth (at least 1)."""
        if self.burst is not None:
            return self.burst
        m = _RATE_RE.match(self.rate)
        assert m is not None
        return max(1, math.ceil(float(m.group(1))))


class StateConfig(_Strict):
    #: SQLite database for approval requests and tool pins.
    db_path: Path = Path(".mcpshield/state.db")


class DashboardConfig(_Strict):
    enabled: bool = True
    host: str = "127.0.0.1"
    port: int = Field(default=8766, ge=1, le=65535)
    #: Access token for the dashboard (it can approve calls). Default: a new
    #: random token at each start, printed in the log as a login URL. May be
    #: written as ``${VAR}`` so the secret stays out of the YAML file.
    token: SecretStr | None = None
    #: Showcase mode: anyone may *view* the dashboard (read-only: deciding an
    #: approval still needs the token). Only turn this on for a dashboard whose
    #: audit log and state hold demo data, never real traffic.
    public: bool = False
    #: The address people use when the dashboard is behind a reverse proxy, e.g.
    #: ``https://mcpshield.example.com``. Its host is accepted (alongside
    #: loopback) and its origin is the one allowed to post approvals.
    public_url: str | None = None

    @field_validator("public_url")
    @classmethod
    def _check_public_url(cls, v: str | None) -> str | None:
        if v is None:
            return v
        from urllib.parse import urlsplit

        parts = urlsplit(v)
        if (
            parts.scheme not in ("http", "https")
            or not parts.hostname
            or parts.path not in ("", "/")
        ):
            raise ValueError("dashboard.public_url must look like https://host[:port]")
        return f"{parts.scheme}://{parts.netloc}"

    @field_validator("token", mode="before")
    @classmethod
    def _expand_token(cls, v: Any, info: ValidationInfo) -> Any:
        return None if v is None else _expand_secret(str(v), info, "dashboard.token")


class ShieldConfig(_Strict):
    version: Literal[1] = 1
    downstream: DownstreamConfig = DownstreamConfig()
    auth: AuthConfig = AuthConfig()
    upstreams: dict[str, UpstreamConfig] = Field(default_factory=dict)
    limits: Limits = Limits()
    policy: PolicyConfig = PolicyConfig()
    llm: LLMConfig = LLMConfig()
    audit: AuditConfig = AuditConfig()
    state: StateConfig = StateConfig()
    detect: DetectConfig = DetectConfig()
    rate_limits: tuple[RateLimit, ...] = ()
    dashboard: DashboardConfig = DashboardConfig()

    @field_validator("upstreams")
    @classmethod
    def _upstream_names(cls, v: dict[str, Any]) -> dict[str, Any]:
        for name in v:
            if not _UPSTREAM_NAME_RE.fullmatch(name):
                raise ValueError(
                    f"upstream name {name!r} must match {_UPSTREAM_NAME_RE.pattern} "
                    f"(it becomes the tool namespace prefix '{name}{NAMESPACE_SEPARATOR}')"
                )
        return v

    def resolve_paths(self, base_dir: Path) -> ShieldConfig:
        """Return a copy with relative file paths resolved against ``base_dir``."""

        def r(p: Path) -> Path:
            return p if p.is_absolute() else (base_dir / p).resolve()

        # stdio upstreams run in the config file's directory (or a path relative
        # to it), so relative args like "./sandbox" don't depend on where the
        # MCP client happened to launch the gateway from.
        upstreams: dict[str, StdioUpstream | HttpUpstream] = {
            name: (
                up.model_copy(update={"cwd": r(up.cwd) if up.cwd else base_dir})
                if isinstance(up, StdioUpstream)
                else up
            )
            for name, up in self.upstreams.items()
        }
        return self.model_copy(
            update={
                "upstreams": upstreams,
                "policy": self.policy.model_copy(
                    update={"file": r(self.policy.file) if self.policy.file else None}
                ),
                "llm": self.llm.model_copy(update={"cache_path": r(self.llm.cache_path)}),
                "audit": self.audit.model_copy(update={"db_path": r(self.audit.db_path)}),
                "state": self.state.model_copy(update={"db_path": r(self.state.db_path)}),
            }
        )


def load_config(
    path: Path | str = DEFAULT_CONFIG_PATH, *, environ: Mapping[str, str] | None = None
) -> ShieldConfig:
    """Load and validate a config file. Relative paths resolve against its directory."""
    path = Path(path)
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError as e:
        raise ConfigError(f"config file not found: {path}") from e
    except yaml.YAMLError as e:
        raise ConfigError(f"invalid YAML in {path}: {e}") from e
    return parse_config(raw if raw is not None else {}, base_dir=path.parent, environ=environ)


def parse_config(
    data: Any, *, base_dir: Path | None = None, environ: Mapping[str, str] | None = None
) -> ShieldConfig:
    """Validate an already-parsed config mapping."""
    from pydantic import ValidationError

    if not isinstance(data, dict):
        raise ConfigError("config root must be a mapping")
    context = {"environ": os.environ if environ is None else environ}
    try:
        cfg = ShieldConfig.model_validate(data, context=context)
    except ValidationError as e:
        # Pydantic includes the offending *input* in its messages; for secret
        # fields that could be a credential, so we rebuild the message from
        # locations and messages only.
        lines = [f"  {'.'.join(str(p) for p in err['loc'])}: {err['msg']}" for err in e.errors()]
        raise ConfigError("invalid configuration:\n" + "\n".join(lines)) from None
    return cfg.resolve_paths(base_dir.resolve()) if base_dir is not None else cfg

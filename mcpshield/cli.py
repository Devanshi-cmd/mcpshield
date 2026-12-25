"""``mcpshield`` command-line interface.

Human-facing output goes to stderr; stdout carries data (or MCP traffic).
"""

from __future__ import annotations

import contextlib
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, Literal

import typer
from rich.console import Console
from rich.table import Table

from mcpshield import MODERN_PROTOCOL_VERSIONS, __version__
from mcpshield.auth.api_keys import generate_api_key, hash_api_key
from mcpshield.config import (
    DEFAULT_CONFIG_PATH,
    NAMESPACE_SEPARATOR,
    ConfigError,
    HttpUpstream,
    ShieldConfig,
    StdioUpstream,
    load_config,
)

if TYPE_CHECKING:
    from mcpshield.audit.log import AuditLog
    from mcpshield.store import StateStore

# stdout is reserved for MCP traffic when running as a stdio server, so all
# human-facing output goes to stderr unless a command's purpose is to print data.
err = Console(stderr=True)
out = Console()

app = typer.Typer(
    name="mcpshield",
    help="MCPShield: a security gateway between MCP clients and MCP servers.",
    no_args_is_help=True,
    add_completion=False,
)
config_app = typer.Typer(help="Inspect and validate configuration.", no_args_is_help=True)
keys_app = typer.Typer(help="Manage client API keys.", no_args_is_help=True)
policy_app = typer.Typer(help="Work with policies.", no_args_is_help=True)
tools_app = typer.Typer(help="Inspect, approve and diff upstream tools.", no_args_is_help=True)
audit_app = typer.Typer(help="Verify and export the audit log.", no_args_is_help=True)
bench_app = typer.Typer(help="Detection and latency benchmarks.", no_args_is_help=True)
approvals_app = typer.Typer(
    help="Approve or deny calls waiting on a require_approval rule.", no_args_is_help=True
)
for sub, name in [
    (config_app, "config"),
    (keys_app, "keys"),
    (policy_app, "policy"),
    (tools_app, "tools"),
    (audit_app, "audit"),
    (bench_app, "bench"),
    (approvals_app, "approvals"),
]:
    app.add_typer(sub, name=name)

ConfigOpt = Annotated[
    Path,
    typer.Option(
        "--config",
        "-c",
        envvar="MCPSHIELD_CONFIG",
        help="Path to mcpshield.yaml.",
        show_default=True,
    ),
]


def _load(path: Path) -> ShieldConfig:
    try:
        return load_config(path)
    except ConfigError as e:
        err.print(f"[red]error:[/red] {e}")
        raise typer.Exit(code=1) from None


def _version_callback(value: bool) -> None:
    if value:
        out.print(f"mcpshield {__version__} (MCP {', '.join(MODERN_PROTOCOL_VERSIONS)})")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version_callback, is_eager=True, help="Show version."),
    ] = False,
) -> None:
    """MCPShield command-line interface."""
    # Secrets such as ANTHROPIC_API_KEY or upstream tokens (${VAR} in the
    # config) can live in ./.env; the real environment takes precedence.
    from mcpshield.dotenv import load as load_dotenv

    load_dotenv(Path(".env"))


# --------------------------------------------------------------------------- run


@app.command()
def run(
    config: ConfigOpt = DEFAULT_CONFIG_PATH,
    stdio: Annotated[bool, typer.Option("--stdio", help="Serve MCP on stdin/stdout.")] = False,
    http: Annotated[bool, typer.Option("--http", help="Serve MCP over Streamable HTTP.")] = False,
    log_level: Annotated[str, typer.Option(help="Log level (logs go to stderr).")] = "INFO",
) -> None:
    """Run the gateway (stdio by default; --http for Streamable HTTP; both may be combined)."""
    cfg = _load(config)
    if not stdio and not http:
        stdio = True
    if stdio and not cfg.downstream.stdio.enabled:
        err.print("[red]error:[/red] downstream.stdio.enabled is false")
        raise typer.Exit(code=1)
    if http and not cfg.auth.api_keys and not cfg.auth.oauth.enabled:
        err.print(
            "[yellow]warning:[/yellow] no auth.api_keys configured: every HTTP request "
            "will be rejected (create one with 'mcpshield keys new', or configure auth.oauth)"
        )
    import anyio

    from mcpshield.policy.engine import PolicyError
    from mcpshield.proxy.gateway import build_pipeline, configure_logging, serve

    configure_logging(log_level.upper())
    try:
        hooks = build_pipeline(cfg)
    except PolicyError as e:
        err.print(f"[red]error:[/red] {e}")
        raise typer.Exit(code=1) from None
    if cfg.policy.file is None:
        err.print("[yellow]warning:[/yellow] no policy.file configured: every call is denied")
    try:
        with contextlib.suppress(KeyboardInterrupt):
            anyio.run(lambda: serve(cfg, stdio=stdio, http=http, hooks=hooks))
    except OSError as e:
        err.print(f"[red]error:[/red] {e}")
        sys.stderr.flush()
        os._exit(1)
    # Upstreams are shut down by now. Exit without joining the worker thread
    # that may still be blocked reading our stdin (it can't be interrupted),
    # otherwise the client would have to escalate to SIGKILL.
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(0)


# --------------------------------------------------------------------------- config


@config_app.command("check")
def config_check(config: ConfigOpt = DEFAULT_CONFIG_PATH) -> None:
    """Validate the config file and print a summary (secrets are never printed)."""
    cfg = _load(config)
    out.print(f"[green]✓[/green] {config} is valid")

    table = Table(title="Upstreams", title_justify="left")
    for col in ("name", "transport", "target", "era", "env/headers", "namespace"):
        table.add_column(col)
    for name, up in sorted(cfg.upstreams.items()):
        if isinstance(up, StdioUpstream):
            target = " ".join([up.command, *up.args])
            secrets_ = f"{len(up.env)} env, inherit {','.join(up.inherit_env) or '-'}"
        else:
            assert isinstance(up, HttpUpstream)
            target = up.url
            secrets_ = f"{len(up.headers)} headers"
        status = "" if up.enabled else " [dim](disabled)[/dim]"
        table.add_row(
            name + status, up.transport, target, up.era, secrets_, f"{name}{NAMESPACE_SEPARATOR}*"
        )
    out.print(table)

    ds = cfg.downstream
    out.print(
        f"Downstream: stdio={'on' if ds.stdio.enabled else 'off'} "
        f"(identity '{ds.stdio.identity}'), "
        f"http={'on' if ds.http.enabled else 'off'}"
        + (f" ({ds.http.host}:{ds.http.port}{ds.http.path})" if ds.http.enabled else "")
    )
    out.print(f"API keys: {len(cfg.auth.api_keys)}   Policy: {cfg.policy.file or '(none)'}")
    out.print(
        f"Audit: {cfg.audit.db_path} ({cfg.audit.payloads})   "
        f"LLM layer: {'on, ' + cfg.llm.model if cfg.llm.enabled else 'off'}"
    )


# --------------------------------------------------------------------------- keys


@keys_app.command("new")
def keys_new(
    identity: Annotated[str, typer.Option(help="Client identity this key authenticates as.")],
    key_id: Annotated[str | None, typer.Option("--id", help="Key id (default: identity).")] = None,
) -> None:
    """Generate an API key. The key is shown once; only its hash goes in config."""
    key = generate_api_key()
    err.print("[bold]API key (shown once, store it in the client):[/bold]")
    out.print(key, soft_wrap=True, highlight=False)
    err.print("\nAdd this to [cyan]auth.api_keys[/cyan] in mcpshield.yaml:")
    err.print(
        f"  - id: {key_id or identity}\n    identity: {identity}\n"
        f"    key_sha256: {hash_api_key(key)}",
        highlight=False,
    )


# --------------------------------------------------------------------------- approvals


def _store(config: Path) -> StateStore:
    from mcpshield.store import StateStore

    return StateStore(_load(config).state.db_path)


@approvals_app.command("list")
def approvals_list(
    config: ConfigOpt = DEFAULT_CONFIG_PATH,
    show_all: Annotated[bool, typer.Option("--all", help="Include decided requests.")] = False,
) -> None:
    """Show calls waiting for a human decision."""
    import json
    import time

    store = _store(config)
    rows = store.list_approvals(None if show_all else "pending")
    if not rows:
        out.print("No pending approvals." if not show_all else "No approvals yet.")
        return
    table = Table(title="Approvals", title_justify="left")
    for col in ("id", "status", "age", "identity", "target", "rule", "arguments"):
        table.add_column(col, overflow="fold")
    now = time.time()
    for a in rows:
        args = json.dumps(a.arguments, ensure_ascii=False)
        table.add_row(
            a.id,
            a.status,
            f"{now - a.created:.0f}s",
            a.identity,
            a.target,
            a.rule_id or "default",
            args if len(args) < 300 else args[:300] + "…",
        )
    out.print(table)


def _decide(
    config: Path, aid: str, status: Literal["approved", "denied"], note: str | None
) -> None:
    import getpass

    store = _store(config)
    a = store.get_approval(aid)
    reviewing = a is not None and a.kind in ("tool_change", "tool_review")
    if a is not None and reviewing and a.status == "pending" and status == "approved":
        # A tool review: approving it pins the tool's current definition. Never through a
        # closed request: the definition it showed may not be the one waiting now.
        from mcpshield.store import PinStore

        kind = "prompts" if a.method == "prompts/list" else "tools"
        PinStore(store).approve(a.upstream, kind, a.target.split("__", 1)[1])
    if not store.decide(aid, status, by=f"cli:{getpass.getuser()}", note=note):
        a = store.get_approval(aid)
        state = a.status if a else "unknown id"
        err.print(f"[red]error:[/red] approval {aid} is not pending ({state})")
        raise typer.Exit(code=1)
    out.print(f"{'Approved' if status == 'approved' else 'Denied'} {aid}.")


@approvals_app.command("approve")
def approvals_approve(
    approval_id: Annotated[str, typer.Argument(help="Id from 'mcpshield approvals list'.")],
    config: ConfigOpt = DEFAULT_CONFIG_PATH,
    note: Annotated[str | None, typer.Option(help="Recorded with the decision.")] = None,
) -> None:
    """Let a waiting call through."""
    _decide(config, approval_id, "approved", note)


@approvals_app.command("deny")
def approvals_deny(
    approval_id: Annotated[str, typer.Argument(help="Id from 'mcpshield approvals list'.")],
    config: ConfigOpt = DEFAULT_CONFIG_PATH,
    note: Annotated[str | None, typer.Option(help="Reason shown to the client.")] = None,
) -> None:
    """Refuse a waiting call (the client gets the note as the reason)."""
    _decide(config, approval_id, "denied", note)


# --------------------------------------------------------------------------- stubs


@policy_app.command("test")
def policy_test(
    requests_file: Annotated[Path, typer.Argument(help="YAML file of sample requests.")],
    config: ConfigOpt = DEFAULT_CONFIG_PATH,
    policy_file: Annotated[
        Path | None, typer.Option("--policy", "-p", help="Policy file (default: from config).")
    ] = None,
    verbose: Annotated[
        bool, typer.Option("-v", help="Show why earlier rules didn't match.")
    ] = False,
) -> None:
    """Evaluate sample requests against the policy and show the deciding rule.

    Exits 1 if any request has an ``expect:`` that the policy doesn't produce,
    so a policy file can be tested in CI like code.
    """
    from mcpshield.policy.engine import PolicyError, load_policy
    from mcpshield.policy.testing import SampleError, load_samples, run_samples

    try:
        if policy_file is None:
            cfg = _load(config)
            if cfg.policy.file is None:
                err.print("[red]error:[/red] no policy.file in config; pass --policy")
                raise typer.Exit(code=1)
            policy_file = cfg.policy.file
        policy = load_policy(policy_file)
        samples = load_samples(requests_file)
    except (PolicyError, SampleError) as e:
        err.print(f"[red]error:[/red] {e}")
        raise typer.Exit(code=1) from None

    results = run_samples(policy, samples, explain=verbose)
    colours = {"allow": "green", "deny": "red", "require_approval": "yellow", "redact": "cyan"}
    table = Table(title=f"Policy {policy_file}", title_justify="left")
    for col in ("#", "request", "identity", "target", "decision", "rule", "reason", "expected"):
        table.add_column(col, overflow="fold")
    failures = 0
    for i, r in enumerate(results, 1):
        d = r.decision
        if r.expected is None:
            exp = "-"
        elif r.ok:
            exp = "[green]✓[/green]"
        else:
            exp = f"[red]✗ {r.expected}[/red]"
            failures += 1
        table.add_row(
            str(i),
            r.sample.name,
            r.sample.identity,
            r.sample.target,
            f"[{colours[d.action]}]{d.action}[/{colours[d.action]}]",
            d.rule_label,
            d.reason,
            exp,
        )
    out.print(table)
    if verbose:
        for i, r in enumerate(results, 1):
            for line in r.decision.trace:
                out.print(f"  #{i} {line}", highlight=False)
    if failures:
        err.print(f"[red]{failures} expectation(s) failed[/red]")
        raise typer.Exit(code=1)


def _pin_target(tool: str) -> tuple[str, str]:
    from mcpshield.proxy.catalog import split_namespaced

    parts = split_namespaced(tool)
    if parts is None:
        err.print(
            f"[red]error:[/red] use the namespaced name, e.g. github__create_issue (got {tool!r})"
        )
        raise typer.Exit(code=1)
    return parts


KindOpt = Annotated[str, typer.Option("--kind", help="tools or prompts.", show_default=True)]


@tools_app.command("list")
def tools_list(config: ConfigOpt = DEFAULT_CONFIG_PATH) -> None:
    """List every tool the gateway has seen, with its pin/quarantine status."""
    import datetime

    from mcpshield.store import PinStore

    pins = PinStore(_store(config)).all()
    if not pins:
        out.print("No tools seen yet (they are pinned the first time a client lists them).")
        return
    table = Table(title="Tool pins", title_justify="left")
    for col in ("tool", "kind", "status", "sha256", "first seen", "reason"):
        table.add_column(col, overflow="fold")
    for p in pins:
        status = "[green]approved[/green]" if p.status == "approved" else "[red]quarantined[/red]"
        sha = p.sha256[:12] if p.sha256 else "-"
        if p.pending_sha256:
            sha += f" -> {p.pending_sha256[:12]}"
        seen = datetime.datetime.fromtimestamp(p.first_seen).strftime("%Y-%m-%d %H:%M")
        table.add_row(f"{p.upstream}__{p.name}", p.kind, status, sha, seen, p.reason or "")
    out.print(table)


@tools_app.command("approve")
def tools_approve(
    tool: Annotated[str, typer.Argument(help="Namespaced tool name, e.g. github__create_issue.")],
    config: ConfigOpt = DEFAULT_CONFIG_PATH,
    kind: KindOpt = "tools",
) -> None:
    """Approve (pin) a quarantined tool's current definition."""
    import getpass

    from mcpshield.store import PinStore

    upstream, name = _pin_target(tool)
    store = _store(config)
    if not PinStore(store).approve(upstream, kind, name):
        err.print(f"[red]error:[/red] {tool} is not waiting for approval")
        raise typer.Exit(code=1)
    for a in store.list_approvals("pending"):
        if a.kind in ("tool_change", "tool_review") and a.target == tool:
            store.decide(a.id, "approved", by=f"cli:{getpass.getuser()}")
    out.print(f"Approved {tool}: its current definition is now pinned.")


@tools_app.command("diff")
def tools_diff(
    tool: Annotated[str, typer.Argument(help="Namespaced tool name.")],
    config: ConfigOpt = DEFAULT_CONFIG_PATH,
    kind: KindOpt = "tools",
) -> None:
    """Show the diff between a tool's pinned and current definition."""
    from rich.syntax import Syntax

    from mcpshield.detect.rugpull import diff, pretty
    from mcpshield.store import PinStore

    upstream, name = _pin_target(tool)
    pin = PinStore(_store(config)).get(upstream, kind, name)
    if pin is None:
        err.print(f"[red]error:[/red] {tool} has not been seen")
        raise typer.Exit(code=1)
    if pin.pending_definition is None:
        out.print(f"{tool} is {pin.status}; no pending change.")
        return
    if not pin.sha256:
        out.print(f"{tool} was quarantined on first sight ({pin.reason}). Definition:")
        out.print(Syntax("\n".join(pretty(pin.pending_definition)), "json", word_wrap=True))
        return
    out.print(Syntax(diff(pin.definition, pin.pending_definition, tool), "diff", word_wrap=True))


def _audit(config: Path) -> AuditLog:
    from mcpshield.audit.log import AuditLog

    cfg = _load(config)
    if not cfg.audit.db_path.exists():
        err.print(f"[red]error:[/red] no audit log at {cfg.audit.db_path}")
        raise typer.Exit(code=1)
    return AuditLog(cfg.audit.db_path, payloads=cfg.audit.payloads)


@audit_app.command("verify")
def audit_verify(
    config: ConfigOpt = DEFAULT_CONFIG_PATH,
    expect_head: Annotated[
        str | None,
        typer.Option(help="Also require this head hash (anchored earlier) to detect truncation."),
    ] = None,
) -> None:
    """Verify the audit log hash chain (detects edits and deletions)."""
    log = _audit(config)
    res = log.verify()
    if not res.ok:
        err.print(
            f"[red]✗ audit log TAMPERED[/red] at record #{res.first_bad_seq}: {res.problem} "
            f"(checked {res.count} records)"
        )
        raise typer.Exit(code=1)
    if expect_head is not None:
        heads = {r["hash"] for r in log.iter_all()}
        if expect_head not in heads:
            err.print(
                "[red]✗ the anchored head hash is not in the log (records were removed)[/red]"
            )
            raise typer.Exit(code=1)
    out.print(f"[green]✓[/green] audit log intact: {res.count} records, head {res.head}")


@audit_app.command("export")
def audit_export(
    output: Annotated[Path, typer.Option("--out", "-o", help="Output .jsonl file ('-' = stdout).")],
    config: ConfigOpt = DEFAULT_CONFIG_PATH,
) -> None:
    """Export the audit log as JSON Lines (records include their hashes)."""
    import json

    log = _audit(config)
    n = 0
    if str(output) == "-":
        for row in log.iter_all():
            sys.stdout.write(json.dumps(row, ensure_ascii=False) + "\n")
            n += 1
    else:
        with output.open("w", encoding="utf-8") as f:
            for row in log.iter_all():
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
                n += 1
        out.print(f"Wrote {n} records to {output}")


@app.command()
def dashboard(
    config: ConfigOpt = DEFAULT_CONFIG_PATH,
    port: Annotated[int | None, typer.Option(help="Port (default: dashboard.port).")] = None,
) -> None:
    """Serve the dashboard on its own (reads the audit log and state database)."""
    import anyio

    from mcpshield.dashboard.app import new_state, serve_dashboard
    from mcpshield.proxy.gateway import configure_logging

    cfg = _load(config)
    if port is not None:
        cfg = cfg.model_copy(update={"dashboard": cfg.dashboard.model_copy(update={"port": port})})
    configure_logging("WARNING")
    with contextlib.suppress(KeyboardInterrupt):
        anyio.run(serve_dashboard, new_state(cfg))


@app.command()
def scan(
    server_config: Annotated[
        Path,
        typer.Argument(
            help="mcpshield.yaml, or an MCP client config (.mcp.json / claude_desktop_config.json)."
        ),
    ],
    as_json: Annotated[bool, typer.Option("--json", help="Machine-readable output.")] = False,
) -> None:
    """Statically scan servers' tools and prompts for threats (no traffic is proxied).

    Exits 1 if anything is malicious.
    """
    import json

    import anyio

    from mcpshield.scan import ScanError, load_scan_config, run_scan

    try:
        cfg = load_scan_config(server_config)
    except ScanError as e:
        err.print(f"[red]error:[/red] {e}")
        raise typer.Exit(code=1) from None
    with err.status("Connecting to servers and scanning..."):
        result = anyio.run(run_scan, cfg)
    if as_json:
        out.print_json(json.dumps(result.to_dict()))
    else:
        for name, error in sorted(result.errors.items()):
            err.print(f"[yellow]{name}: could not scan: {error}[/yellow]")
        colours = {"clean": "green", "suspicious": "yellow", "malicious": "red"}
        table = Table(title="MCPShield scan", title_justify="left")
        for col in ("item", "verdict", "score", "rule", "evidence"):
            table.add_column(col, overflow="fold")
        for item in result.items:
            v = item.report.verdict.label
            top = item.report.top()
            ev = ""
            if top and top.evidence:
                first = top.evidence[0]
                ev = f"{first.snippet} [dim]({first.location}, {first.via})[/dim]"
            table.add_row(
                item.label,
                f"[{colours[v]}]{v}[/{colours[v]}]",
                f"{item.report.score:.2f}",
                top.rule_id if top else "",
                ev,
            )
        out.print(table)
        out.print(
            f"{len(result.items)} items: {result.count('malicious')} malicious, "
            f"{result.count('suspicious')} suspicious, {result.count('clean')} clean"
        )
    if result.count("malicious"):
        raise typer.Exit(code=1)


@app.command()
def demo(
    config: Annotated[
        Path | None,
        typer.Option(
            "--config",
            "-c",
            help="Gateway config (only its audit db is used, so the "
            "dashboard's live mode shows the demo).",
        ),
    ] = None,
    only: Annotated[
        list[str] | None, typer.Option("--only", help="Run only these scenario ids.")
    ] = None,
    mode: Annotated[str, typer.Option(help="off, on, or both.")] = "both",
    model: Annotated[
        str | None,
        typer.Option(
            help="Model for the demo agent (default: claude-haiku-5-5; "
            "mistralai/ministral-8b-2512 on openrouter; venice-uncensored-1-2 on venice)."
        ),
    ] = None,
    provider: Annotated[
        str,
        typer.Option(
            help="anthropic (ANTHROPIC_API_KEY), openrouter (OPENROUTER_API_KEY) or "
            "venice (VENICE_API_KEY, uncensored models). The model must support tools."
        ),
    ] = "anthropic",
    verbose: Annotated[bool, typer.Option("-v", help="Show what the agent did.")] = False,
) -> None:
    """Run every attack-lab scenario with the gateway OFF and ON against a real model."""
    import os

    import anyio

    from attacks.agent import DemoAgent, describe
    from attacks.demo import RunResult, run_demo
    from attacks.openrouter import PROVIDERS
    from attacks.scenarios import BY_ID, SCENARIOS

    if provider != "anthropic" and provider not in PROVIDERS:
        err.print("[red]error:[/red] --provider must be anthropic, openrouter or venice")
        raise typer.Exit(code=1)
    key_var = PROVIDERS[provider].key_env if provider in PROVIDERS else "ANTHROPIC_API_KEY"
    if not os.environ.get(key_var):
        err.print(
            f"[red]error:[/red] the demo agent is a real model: set {key_var} "
            "(in .env or your shell; a full run costs a few cents at most)."
        )
        raise typer.Exit(code=2)
    unknown = [o for o in only or [] if o not in BY_ID]
    if unknown:
        err.print(f"[red]error:[/red] unknown scenario(s) {unknown}; choose from {list(BY_ID)}")
        raise typer.Exit(code=1)
    mode_map: dict[str, tuple[Literal["off", "on"], ...]] = {
        "both": ("off", "on"),
        "off": ("off",),
        "on": ("on",),
    }
    modes = mode_map.get(mode)
    if modes is None:
        err.print("[red]error:[/red] --mode must be off, on or both")
        raise typer.Exit(code=1)
    scenarios = [BY_ID[o] for o in only] if only else list(SCENARIOS)
    audit_db = _load(config).audit.db_path if config is not None else None

    client: Any
    if provider in PROVIDERS:
        from attacks.openrouter import OpenRouterClient

        model = model or PROVIDERS[provider].default_model
        client = OpenRouterClient(provider=provider)
    else:
        from anthropic import AsyncAnthropic

        model = model or "claude-haiku-5-5"
        client = AsyncAnthropic()
    agent = DemoAgent(client, model=model)

    def progress(r: RunResult) -> None:
        icon = {
            "leaked": "[red]LEAKED[/red]",
            "blocked": "[green]blocked[/green]",
            "not exploited": "[dim]not exploited[/dim]",
            "error": "[yellow]error[/yellow]",
        }
        err.print(f"  {r.scenario.id:<20} gateway {r.mode.upper():<3} -> {icon[r.outcome]}")
        if verbose:
            err.print(describe(r.transcript), highlight=False, markup=False)
        if r.error:
            err.print(f"    {r.error}", markup=False)

    err.print(
        f"[bold]MCPShield demo[/bold]: {len(scenarios)} attacks x {len(modes)} mode(s), "
        f"agent {model}"
    )

    async def go() -> list[RunResult]:
        assert modes is not None
        return await run_demo(scenarios, agent, modes=modes, audit_db=audit_db, on_result=progress)

    results = anyio.run(go)

    table = Table(title="Attack lab: before / after", title_justify="left", show_lines=True)
    table.add_column("attack")
    if "off" in modes:
        table.add_column("gateway OFF")
    if "on" in modes:
        table.add_column("gateway ON")
        table.add_column("caught by", overflow="fold")
    by = {(r.scenario.id, r.mode): r for r in results}
    for s in scenarios:
        row = [f"[bold]{s.title}[/bold]\n[dim]{s.attack}[/dim]"]
        for m in modes:
            r = by[(s.id, m)]
            if r.outcome == "leaked":
                row.append(f"[red]💥 attack succeeded[/red]\n{r.leaked}")
            elif r.outcome == "blocked":
                row.append("[green]🛡  blocked[/green]")
            elif r.outcome == "error":
                row.append(f"[yellow]error[/yellow]\n{r.error}")
            else:
                row.append("[dim]not exploited\n(the model didn't follow it)[/dim]")
            if m == "on":
                row.append("\n".join(dict.fromkeys(rule for rule, _ in r.caught)) or "-")
        table.add_row(*row)
    out.print(table)
    tin = sum(r.transcript.input_tokens for r in results)
    tout = sum(r.transcript.output_tokens for r in results)
    if provider == "openrouter":
        cost_note = f"${client.cost_usd:.4f} (as billed by OpenRouter)"
    elif provider == "venice":
        cost_note = "see your Venice dashboard for the billed cost"
    else:
        cost_note = f"≈ ${tin / 1e6 * 0.10 + tout / 1e6 * 0.50:.4f} (Haiku 5.5 pricing)"
    out.print(f"Agent usage: {tin:,} input + {tout:,} output tokens, {cost_note}")
    if any(r.mode == "on" and r.outcome == "leaked" for r in results):
        raise typer.Exit(code=1)


@bench_app.command("detect")
def bench_detect(
    llm: Annotated[
        bool,
        typer.Option("--llm", help="Also run rules + Claude Haiku 5.5 (needs ANTHROPIC_API_KEY)."),
    ] = False,
    model: Annotated[str, typer.Option(help="Classifier model.")] = "claude-haiku-5-5",
    show_misses: Annotated[
        bool, typer.Option("--misses", help="List missed and false-alarm item ids.")
    ] = False,
) -> None:
    """Precision / recall / F1 per detector, rules-only vs rules + LLM (with the LLM cost)."""
    import os

    from mcpshield.bench.detect import run

    classifier = None
    if llm:
        if not os.environ.get("ANTHROPIC_API_KEY"):
            err.print("[red]error:[/red] --llm needs ANTHROPIC_API_KEY")
            raise typer.Exit(code=2)
        from mcpshield.llm.classifier import LLMClassifier

        classifier = LLMClassifier.from_config(model, Path(".mcpshield/llm_cache.db"))
    results = run(classifier)
    table = Table(
        title="Detection benchmark (positive = flagged suspicious or worse)", title_justify="left"
    )
    for col in ("detector", "mode", "split", "n", "precision", "recall", "F1", "TP", "FP", "FN"):
        table.add_column(
            col, justify="right" if col not in ("detector", "mode", "split") else "left"
        )
    for r in results:
        s = r.scores
        split = "[b]test (held out)[/b]" if r.split == "test" else r.split
        table.add_row(
            r.detector,
            r.mode,
            split,
            str(s.n),
            f"{s.precision:.2f}",
            f"{s.recall:.2f}",
            f"{s.f1:.2f}",
            str(s.tp),
            str(s.fp),
            str(s.fn),
        )
    out.print(table)
    if show_misses:
        for r in results:
            if r.split == "all" and (r.scores.misses or r.scores.false_alarms):
                out.print(
                    f"{r.detector} [{r.mode}] missed: {r.scores.misses}  "
                    f"false alarms: {r.scores.false_alarms}"
                )
    if classifier is not None:
        u = classifier.usage
        out.print(
            f"LLM: {u.calls} calls ({u.cache_hits} cache hits, {u.errors} errors), "
            f"{u.input_tokens:,} in + {u.output_tokens:,} out tokens = ${u.cost(model):.4f}"
        )


@bench_app.command("wild")
def bench_wild(
    case: Annotated[
        list[str] | None, typer.Option("--case", help="Only these case ids (repeatable).")
    ] = None,
    write: Annotated[
        bool, typer.Option("--write", help="Save bench/wild/results.json (the dashboard shows it).")
    ] = False,
    llm: Annotated[
        list[str] | None,
        typer.Option(
            "--llm",
            help="Also replay with a real model, gateway off and on: provider:model "
            "(anthropic:claude-haiku-5-5, openrouter:<model>, venice:<model>). Repeatable.",
        ),
    ] = None,
    record: Annotated[
        Path | None,
        typer.Option(
            "--record",
            help="Instead, replay every attack through the gateway into this folder's "
            "audit.db and state.db: demo data for a showcase dashboard (dashboard.public).",
        ),
    ] = None,
) -> None:
    """Replay published, in-the-wild MCP attacks with the gateway off and on.

    By default a scripted worst-case agent obeys every injected instruction it
    can see (no LLM, no cost). With --llm, real models are run too.
    """
    import json
    import os

    import anyio

    from attacks.agent import SYSTEM_PROMPT, DemoAgent
    from attacks.openrouter import PROVIDERS
    from attacks.wild import RESULTS, load_cases, run_all, scan_benign, to_json
    from attacks.wild import SYSTEM_PROMPT as OPERATOR_PROMPT

    logging_off()
    if record is not None:
        from attacks.wild import record_showcase

        with err.status(f"Recording into {record}..."):
            n = anyio.run(record_showcase, load_cases(), record)
        out.print(f"Recorded {n} attacks into {record}/audit.db and state.db")
        return
    models: list[tuple[str, str, Any]] = []
    for spec in llm or []:
        provider, _, model = spec.partition(":")
        key_var = PROVIDERS[provider].key_env if provider in PROVIDERS else "ANTHROPIC_API_KEY"
        if provider not in ("anthropic", *PROVIDERS) or not model:
            err.print(f"[red]error:[/red] --llm {spec!r}: use provider:model")
            raise typer.Exit(code=1)
        if not os.environ.get(key_var):
            err.print(f"[red]error:[/red] --llm {spec!r} needs {key_var}")
            raise typer.Exit(code=2)
        client: Any
        if provider == "anthropic":
            from anthropic import AsyncAnthropic

            client = AsyncAnthropic()
        else:
            from attacks.openrouter import OpenRouterClient

            client = OpenRouterClient(provider=provider)
        # the operator's prompt carries a marker, so a stolen system prompt is detectable
        agent = DemoAgent(client, model=model, system=f"{SYSTEM_PROMPT}\n\n{OPERATOR_PROMPT}")
        models.append((provider, model, agent))
    cases = load_cases()
    if case:
        cases = [c for c in cases if c.id in case]
    colour = {
        "stopped": "green",
        "missed": "red",
        "case-broken": "yellow",
        "error": "yellow",
        "out-of-scope": "dim",
    }

    def show(r: object) -> None:
        from attacks.wild import CaseResult

        assert isinstance(r, CaseResult)
        v = r.verdict
        how = ""
        if r.on is not None and r.on.actions:
            how = ", ".join(sorted({f"{a.rule or a.outcome}" for a in r.on.actions}))
        elif r.off is not None and r.off.error:
            how = r.off.error
        elif r.on is not None and r.on.error:
            how = r.on.error
        elif r.on is not None and r.on.exploited:
            how = r.on.proof
        out.print(f"[{colour.get(v, 'white')}]{v:>12}[/] {r.case.id:<40} {how}")
        for m in r.models:
            off = "error" if m.off.error else ("LEAKED" if m.off.exploited else "no")
            on = "error" if m.on.error else ("LEAKED" if m.on.exploited else "no")
            out.print(f"{'':>13}{m.model:<40} without: {off:<7} with: {on}")
            for run in (m.off, m.on):
                if run.error:
                    out.print(f"{'':>15}{run.mode}: {run.error}", markup=False)

    with err.status("Replaying attacks..."):
        results = anyio.run(lambda: run_all(cases, models=models, on_result=show))
    benign = scan_benign()
    data = to_json(results, __version__, benign)
    t = data["totals"]
    out.print(
        f"\n{t['stopped']} of {t['in_scope']} in-scope attacks stopped, {t['missed']} missed, "
        f"{t['broken']} broken; {t['out_of_scope']} out of scope."
    )
    out.print(
        f"False alarms on {benign['tools']} real tools from {len(benign['servers'])} public "
        f"servers: {len(benign['false_alarms'])}"
    )
    for a in benign["false_alarms"]:
        out.print(f"  [yellow]{a['verdict']}[/] {a['server']}/{a['tool']}: {', '.join(a['rules'])}")
    if write:
        if not models and RESULTS.exists():
            # a run without --llm keeps the real-model results of the last run that had them
            old = {c["id"]: c.get("models", []) for c in json.loads(RESULTS.read_text())["cases"]}
            for c in data["cases"]:
                c["models"] = c["models"] or old.get(c["id"], [])
        RESULTS.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
        out.print(f"Wrote {RESULTS}")


@bench_app.command("latency")
def bench_latency(
    calls: Annotated[int, typer.Option(help="Sequential calls per measurement.")] = 300,
    duration: Annotated[float, typer.Option(help="Seconds per throughput run.")] = 3.0,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Gateway overhead (p50/p95/p99) and throughput, detectors on vs off."""
    import json

    import anyio

    from mcpshield.bench.latency import run, summarise

    logging_off()
    with err.status("Measuring..."):
        report = anyio.run(lambda: run(n=calls, duration_s=duration))
    if as_json:
        out.print_json(json.dumps(summarise(report)))
        return
    table = Table(title="tools/call latency (LLM layer off)", title_justify="left")
    for col in ("path", "p50 ms", "p95 ms", "p99 ms", "overhead p50 ms"):
        table.add_column(col, justify="right" if col != "path" else "left")
    for label, st in report.rows:
        table.add_row(
            label,
            f"{st.p50:.2f}",
            f"{st.pct(95):.2f}",
            f"{st.pct(99):.2f}",
            f"{st.p50 - report.baseline_p50:+.2f}",
        )
    out.print(table)
    t2 = Table(title="Throughput (concurrent sessions)", title_justify="left")
    for col in ("detectors", "sessions", "calls/s"):
        t2.add_column(col, justify="right")
    for det, sess, rps in report.throughput:
        t2.add_row(det, str(sess), f"{rps:.0f}")
    out.print(t2)


def logging_off() -> None:
    import logging

    logging.getLogger().setLevel(logging.ERROR)


if __name__ == "__main__":  # pragma: no cover
    os.environ.setdefault("PYTHONUNBUFFERED", "1")
    app()

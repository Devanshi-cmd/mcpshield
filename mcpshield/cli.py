"""``mcpshield`` command-line interface.

M1 implements ``config check`` and ``keys new``. Other commands exist so the
CLI surface is visible from day one; they exit with status 2 and name the
milestone that implements them.
"""

from __future__ import annotations

import contextlib
import os
import sys
from pathlib import Path
from typing import Annotated, NoReturn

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
for sub, name in [
    (config_app, "config"),
    (keys_app, "keys"),
    (policy_app, "policy"),
    (tools_app, "tools"),
    (audit_app, "audit"),
    (bench_app, "bench"),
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


def _not_yet(milestone: str) -> NoReturn:
    err.print(f"[yellow]Not implemented yet; arrives in {milestone}.[/yellow]")
    raise typer.Exit(code=2)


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
    if http and not cfg.auth.api_keys:
        err.print(
            "[yellow]warning:[/yellow] no auth.api_keys configured: every HTTP request "
            "will be rejected (create one with 'mcpshield keys new')"
        )
    import anyio

    from mcpshield.proxy.gateway import configure_logging, serve

    configure_logging(log_level.upper())
    try:
        with contextlib.suppress(KeyboardInterrupt):
            anyio.run(lambda: serve(cfg, stdio=stdio, http=http))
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


# --------------------------------------------------------------------------- stubs


@policy_app.command("test")
def policy_test(
    requests_file: Annotated[Path, typer.Argument(help="YAML/JSON file of sample requests.")],
    config: ConfigOpt = DEFAULT_CONFIG_PATH,
) -> None:
    """Evaluate sample requests against the policy and show the deciding rule."""
    _not_yet("M4")


@tools_app.command("list")
def tools_list(config: ConfigOpt = DEFAULT_CONFIG_PATH) -> None:
    """List upstream tools with their pin/quarantine status."""
    _not_yet("M5")


@tools_app.command("approve")
def tools_approve(
    tool: Annotated[str, typer.Argument(help="Namespaced tool name, e.g. github__create_issue.")],
    config: ConfigOpt = DEFAULT_CONFIG_PATH,
) -> None:
    """Approve (pin) a quarantined tool definition."""
    _not_yet("M5")


@tools_app.command("diff")
def tools_diff(
    tool: Annotated[str, typer.Argument(help="Namespaced tool name.")],
    config: ConfigOpt = DEFAULT_CONFIG_PATH,
) -> None:
    """Show the diff between a tool's pinned and current definition."""
    _not_yet("M5")


@audit_app.command("verify")
def audit_verify(config: ConfigOpt = DEFAULT_CONFIG_PATH) -> None:
    """Verify the audit log hash chain (detects edits and deletions)."""
    _not_yet("M7")


@audit_app.command("export")
def audit_export(
    output: Annotated[Path, typer.Option("--out", "-o", help="Output .jsonl file.")],
    config: ConfigOpt = DEFAULT_CONFIG_PATH,
) -> None:
    """Export the audit log as JSON Lines."""
    _not_yet("M7")


@app.command()
def scan(
    server_config: Annotated[
        Path, typer.Argument(help="Config file naming the server(s) to scan.")
    ],
) -> None:
    """Statically scan a server's tools for threats without proxying traffic."""
    _not_yet("M5")


@app.command()
def demo(config: ConfigOpt = DEFAULT_CONFIG_PATH) -> None:
    """Run every attack-lab scenario with the gateway OFF and ON (needs ANTHROPIC_API_KEY)."""
    _not_yet("M6")


@bench_app.command("detect")
def bench_detect() -> None:
    """Precision / recall / F1 per detector, rules-only vs rules + LLM."""
    _not_yet("M9")


@bench_app.command("latency")
def bench_latency() -> None:
    """Gateway overhead (p50/p95/p99) and throughput, detectors on vs off."""
    _not_yet("M9")


if __name__ == "__main__":  # pragma: no cover
    os.environ.setdefault("PYTHONUNBUFFERED", "1")
    app()

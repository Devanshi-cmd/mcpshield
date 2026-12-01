"""Gateway entry points (``mcpshield run``)."""

from __future__ import annotations

import logging
import signal
import sys

import anyio

from mcpshield.config import ShieldConfig
from mcpshield.proxy.core import Gateway
from mcpshield.proxy.hooks import Hooks
from mcpshield.proxy.session import StdioConnection
from mcpshield.proxy.transports import stdio_server_transport

log = logging.getLogger(__name__)


def configure_logging(level: str = "INFO") -> None:
    """Log to stderr only: stdout carries MCP traffic in stdio mode."""
    logging.basicConfig(
        stream=sys.stderr,
        level=level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    # httpx logs every request URL at INFO; upstream URLs may carry tokens.
    logging.getLogger("httpx").setLevel(logging.WARNING)


async def _cancel_on_signal(scope: anyio.CancelScope) -> None:
    # MCP clients stop stdio servers by closing stdin, then SIGINT/SIGTERM.
    # Cancelling (rather than dying) lets every upstream child be shut down.
    with anyio.open_signal_receiver(signal.SIGINT, signal.SIGTERM) as signals:
        async for signum in signals:
            log.info("received %s, shutting down", signal.Signals(signum).name)
            scope.cancel()
            return


async def serve(
    config: ShieldConfig, *, stdio: bool, http: bool, hooks: Hooks | None = None
) -> None:
    """Run the gateway until stdin closes (stdio mode) or a signal arrives."""
    sock = None
    if http:
        from mcpshield.proxy.http_server import bind_socket, serve_http

        sock = bind_socket(config.downstream.http)  # fail fast on a busy port
    async with Gateway(config, hooks) as gw, anyio.create_task_group() as tg:
        tg.start_soon(_cancel_on_signal, tg.cancel_scope)
        if config.dashboard.enabled and hooks is not None and hasattr(hooks, "audit"):
            from mcpshield.dashboard.app import new_state, serve_dashboard

            tg.start_soon(serve_dashboard, new_state(config, pipeline=hooks))
        if sock is not None:
            tg.start_soon(serve_http, gw, config.downstream.http, sock)
        if stdio:
            transport = stdio_server_transport(config.limits.max_message_bytes)
            conn = StdioConnection(gw, transport, config.downstream.stdio.identity)
            await conn.run()
            tg.cancel_scope.cancel()  # the stdio client is gone: shut everything down


async def run_stdio(config: ShieldConfig) -> None:
    await serve(config, stdio=True, http=False)


def build_pipeline(config: ShieldConfig) -> Hooks:
    """The full security pipeline for ``mcpshield run``."""
    from mcpshield.pipeline import Pipeline

    return Pipeline.from_config(config)

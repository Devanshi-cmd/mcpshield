"""Gateway entry points."""

from __future__ import annotations

import logging
import signal
import sys

import anyio

from mcpshield.config import ShieldConfig
from mcpshield.proxy.session import DownstreamSession
from mcpshield.proxy.transports import stdio_server_transport

log = logging.getLogger(__name__)


def configure_logging(level: str = "INFO") -> None:
    """Log to stderr only: stdout carries MCP traffic in stdio mode."""
    logging.basicConfig(
        stream=sys.stderr,
        level=level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


async def _cancel_on_signal(scope: anyio.CancelScope) -> None:
    # MCP clients stop stdio servers by closing stdin, then SIGINT/SIGTERM.
    # Cancelling (rather than dying) lets every upstream child be shut down.
    with anyio.open_signal_receiver(signal.SIGINT, signal.SIGTERM) as signals:
        async for signum in signals:
            log.info("received %s, shutting down", signal.Signals(signum).name)
            scope.cancel()
            return


async def run_stdio(config: ShieldConfig) -> None:
    """Serve one client over the gateway's own stdin/stdout until it disconnects."""
    transport = stdio_server_transport(config.limits.max_message_bytes)
    session = DownstreamSession(transport, config.downstream.stdio.identity, config)
    async with anyio.create_task_group() as tg:
        tg.start_soon(_cancel_on_signal, tg.cancel_scope)
        await session.run()
        tg.cancel_scope.cancel()

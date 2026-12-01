"""Message transports: raw JSON-RPC objects over byte streams.

We implement stdio framing ourselves rather than use ``mcp.client.stdio``
because the SDK transport (a) always merges HOME/LOGNAME/PATH/SHELL/TERM/USER
into the child environment, while our rule is "only variables listed in
config", and (b) has no per-message size limit.
"""

from __future__ import annotations

import io
import logging
import os
import shutil
import signal
import sys
from collections.abc import Mapping
from contextlib import suppress
from pathlib import Path
from typing import BinaryIO, Protocol, cast

import anyio
from anyio.abc import ByteReceiveStream, ByteSendStream, Process

from mcpshield.proxy.framing import LineReader
from mcpshield.proxy.jsonrpc import JSONObject, MessageTooLarge, decode, encode

log = logging.getLogger(__name__)

#: How much of an upstream's stderr line we echo (stderr is diagnostics only).
_STDERR_LINE_LIMIT = 4096


class TransportClosed(Exception):
    """The peer closed the connection."""


class ProtocolViolation(Exception):
    """The peer sent something that is not a valid framed JSON message."""


class MessageTransport(Protocol):
    """A bidirectional stream of decoded JSON-RPC messages."""

    async def send(self, msg: JSONObject) -> None: ...

    async def receive(self) -> object:
        """Return the next decoded JSON value. Raises ``TransportClosed`` at EOF,
        ``MessageTooLarge`` for an oversized message, ``ProtocolViolation`` for
        undecodable input."""
        ...

    async def aclose(self) -> None: ...


class StreamTransport:
    """Newline-delimited JSON over a pair of byte streams."""

    def __init__(self, rx: ByteReceiveStream, tx: ByteSendStream, max_bytes: int) -> None:
        self._reader = LineReader(rx, max_bytes)
        self._tx = tx
        self._max = max_bytes
        self._send_lock = anyio.Lock()

    async def send(self, msg: JSONObject) -> None:
        data = encode(msg)
        if len(data) > self._max:
            raise MessageTooLarge(len(data), self._max)
        async with self._send_lock:  # one writer at a time: lines must not interleave
            try:
                await self._tx.send(data)
            except (anyio.BrokenResourceError, anyio.ClosedResourceError, OSError) as e:
                raise TransportClosed(str(e)) from e

    async def receive(self) -> object:
        line = await self._reader.readline()
        if line is None:
            raise TransportClosed("end of stream")
        try:
            return decode(line)
        except (ValueError, UnicodeDecodeError) as e:
            raise ProtocolViolation(f"invalid JSON: {e}") from e

    async def aclose(self) -> None:
        with suppress(Exception):
            await self._tx.aclose()


class _StdinStream(ByteReceiveStream):
    """Our own stdin as an anyio byte stream.

    anyio's ``FileReadStream`` calls ``read(n)``, which on a pipe blocks until
    *n* bytes arrive; ``read1`` returns whatever is available.
    """

    def __init__(self, fd: BinaryIO) -> None:
        self._fd = cast(io.BufferedReader, fd)

    async def receive(self, max_bytes: int = 65536) -> bytes:
        data: bytes = await anyio.to_thread.run_sync(
            self._fd.read1, max_bytes, abandon_on_cancel=True
        )
        if not data:
            raise anyio.EndOfStream
        return data

    async def aclose(self) -> None:
        return None


class _StdoutStream(ByteSendStream):
    def __init__(self, fd: BinaryIO) -> None:
        self._fd = fd

    def _write(self, data: bytes) -> None:
        self._fd.write(data)
        self._fd.flush()

    async def send(self, item: bytes) -> None:
        await anyio.to_thread.run_sync(self._write, item)

    async def aclose(self) -> None:
        return None


def stdio_server_transport(max_bytes: int) -> StreamTransport:
    """The gateway's own stdin/stdout, used when a client launches it as a stdio server."""
    return StreamTransport(
        _StdinStream(sys.stdin.buffer), _StdoutStream(sys.stdout.buffer), max_bytes
    )


def resolve_command(command: str, env: Mapping[str, str]) -> str:
    """Resolve ``command`` against the *child's* PATH, not the gateway's."""
    if os.sep in command:
        return command
    found = shutil.which(command, path=env.get("PATH", ""))
    if found is None:
        raise FileNotFoundError(f"command {command!r} not found on the upstream's PATH")
    return found


class StdioProcessTransport(StreamTransport):
    """Spawns an upstream MCP server and talks to it over its stdin/stdout."""

    def __init__(self, process: Process, name: str, max_bytes: int) -> None:
        assert process.stdout is not None
        assert process.stdin is not None
        super().__init__(process.stdout, process.stdin, max_bytes)
        self.process = process
        self.name = name

    @classmethod
    async def spawn(
        cls,
        name: str,
        command: str,
        args: list[str],
        env: dict[str, str],
        cwd: Path | None,
        max_bytes: int,
    ) -> StdioProcessTransport:
        exe = resolve_command(command, env)
        process = await anyio.open_process(
            [exe, *args],
            env=env,  # exact environment; nothing inherited implicitly
            cwd=cwd,
            start_new_session=True,  # own process group so we can kill the whole tree
        )
        return cls(process, name, max_bytes)

    async def drain_stderr(self) -> None:
        """Copy the upstream's stderr to ours, prefixed, so the pipe never fills up."""
        if self.process.stderr is None:
            return
        reader = LineReader(self.process.stderr, _STDERR_LINE_LIMIT)
        while True:
            try:
                line = await reader.readline()
            except MessageTooLarge:
                continue
            if line is None:
                return
            text = line.decode("utf-8", errors="replace")
            print(f"[upstream:{self.name}] {text}", file=sys.stderr, flush=True)

    async def aclose(self) -> None:
        """Graceful shutdown per spec: close stdin, wait, SIGTERM, then SIGKILL the group."""
        await super().aclose()
        proc = self.process
        with anyio.move_on_after(2):
            await proc.wait()
            return
        for sig in (signal.SIGTERM, signal.SIGKILL):
            with suppress(ProcessLookupError, PermissionError):
                os.killpg(proc.pid, sig)
            with anyio.move_on_after(2):
                await proc.wait()
                return
        log.warning("upstream %s (pid %s) did not exit", self.name, proc.pid)

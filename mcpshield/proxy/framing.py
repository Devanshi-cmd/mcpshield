"""Newline-delimited message framing with a hard size limit.

The SDK's stdio readers accumulate a line until they see ``\\n`` with no upper
bound, so a peer that never sends a newline can exhaust the gateway's memory.
:class:`LineReader` caps every line at ``max_bytes`` and *discards* the rest of
an oversized line without buffering it.
"""

from __future__ import annotations

import anyio
from anyio.abc import ByteReceiveStream

from mcpshield.proxy.jsonrpc import MessageTooLarge


class LineReader:
    """Read newline-terminated lines (without the terminator) from a byte stream."""

    def __init__(self, stream: ByteReceiveStream, max_bytes: int, chunk_size: int = 65536) -> None:
        self._stream = stream
        self._max = max_bytes
        self._chunk = chunk_size
        self._buf = bytearray()
        self._eof = False
        self._discarding = False  # inside an oversized line, skipping to its end

    async def _fill(self) -> bool:
        if self._eof:
            return False
        try:
            data = await self._stream.receive(self._chunk)
        except (anyio.EndOfStream, anyio.ClosedResourceError, anyio.BrokenResourceError):
            self._eof = True
            return False
        self._buf.extend(data)
        return True

    async def readline(self) -> bytes | None:
        """Return the next line, ``None`` at EOF, or raise :class:`MessageTooLarge`.

        After ``MessageTooLarge`` the reader stays usable: the remainder of the
        oversized line is skipped and the next call returns the following line.
        """
        while True:
            nl = self._buf.find(b"\n")
            if self._discarding:
                if nl >= 0:
                    del self._buf[: nl + 1]
                    self._discarding = False
                    continue
                self._buf.clear()
                if not await self._fill():
                    return None
                continue
            if nl >= 0:
                if nl > self._max:
                    del self._buf[: nl + 1]
                    raise MessageTooLarge(nl, self._max)
                line = bytes(self._buf[:nl])
                del self._buf[: nl + 1]
                if line.endswith(b"\r"):
                    line = line[:-1]
                if not line.strip():
                    continue  # tolerate blank lines
                return line
            if len(self._buf) > self._max:
                size = len(self._buf)
                self._buf.clear()
                self._discarding = True
                raise MessageTooLarge(size, self._max)
            if not await self._fill():
                if self._buf.strip():
                    line = bytes(self._buf)
                    self._buf.clear()
                    return line
                return None

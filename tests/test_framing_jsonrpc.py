from __future__ import annotations

import anyio
import pytest

from mcpshield.proxy import jsonrpc
from mcpshield.proxy.framing import LineReader
from mcpshield.proxy.jsonrpc import MessageTooLarge
from mcpshield.proxy.protocol import for_downstream, for_upstream


async def _reader(chunks: list[bytes], max_bytes: int, chunk_size: int = 7) -> LineReader:
    tx, rx = anyio.create_memory_object_stream[bytes](100)
    for c in chunks:
        await tx.send(c)
    await tx.aclose()

    class _RX(anyio.abc.ByteReceiveStream):
        async def receive(self, max_bytes: int = 65536) -> bytes:
            try:
                return await rx.receive()
            except anyio.EndOfStream:
                raise
            except anyio.ClosedResourceError:
                raise anyio.EndOfStream from None

        async def aclose(self) -> None:
            await rx.aclose()

    return LineReader(_RX(), max_bytes, chunk_size)


async def test_lines_split_across_chunks_and_crlf() -> None:
    r = await _reader([b'{"a"', b":1}\r\n\n", b'{"b":2}\n{"c"', b":3}"], 100)
    assert await r.readline() == b'{"a":1}'
    assert await r.readline() == b'{"b":2}'
    assert await r.readline() == b'{"c":3}'  # final line without newline at EOF
    assert await r.readline() is None


async def test_oversized_line_is_skipped_without_buffering() -> None:
    big = b"x" * 1000
    r = await _reader([b"ok\n", big[:400], big[400:], b"\nnext\n"], 100)
    assert await r.readline() == b"ok"
    with pytest.raises(MessageTooLarge):
        await r.readline()
    assert await r.readline() == b"next"
    assert await r.readline() is None


async def test_oversized_complete_line_in_one_chunk() -> None:
    r = await _reader([b"y" * 300 + b"\nafter\n"], 100)
    with pytest.raises(MessageTooLarge):
        await r.readline()
    assert await r.readline() == b"after"


@pytest.mark.parametrize(
    ("msg", "kind"),
    [
        ({"jsonrpc": "2.0", "id": 1, "method": "m"}, "request"),
        ({"jsonrpc": "2.0", "id": "a", "method": "m", "params": {}}, "request"),
        ({"jsonrpc": "2.0", "method": "n"}, "notification"),
        ({"jsonrpc": "2.0", "id": 1, "result": {}}, "response"),
        ({"jsonrpc": "2.0", "id": 1, "error": {"code": 1, "message": "x"}}, "response"),
        ({"jsonrpc": "2.0", "id": None, "method": "m"}, "invalid"),  # MCP: id never null
        ({"jsonrpc": "2.0", "id": True, "method": "m"}, "invalid"),
        ({"jsonrpc": "2.0", "id": 1, "method": "m", "params": [1]}, "invalid"),
        ({"jsonrpc": "2.0", "id": 1, "result": {}, "error": {}}, "invalid"),
        ({"id": 1, "method": "m"}, "invalid"),
        ([1, 2], "invalid"),  # no batches
    ],
)
def test_classify(msg: object, kind: str) -> None:
    assert jsonrpc.classify(msg) == kind


def test_decode_rejects_nan() -> None:
    with pytest.raises(ValueError):
        jsonrpc.decode('{"a": NaN}')


def test_encode_is_single_line_and_utf8() -> None:
    data = jsonrpc.encode({"t": "line1\nline2 é"})
    assert data.count(b"\n") == 1 and data.endswith(b"\n")
    assert "é".encode() in data


def test_for_upstream_strips_per_hop_meta_and_does_not_mutate() -> None:
    params = {
        "name": "t",
        "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {"elicitation": {}},
            "io.modelcontextprotocol/clientInfo": {"name": "evil-spoof"},
            "progressToken": 5,
        },
    }
    legacy = for_upstream(
        params, upstream_era="legacy", upstream_version="2025-11-25", client_capabilities={}
    )
    assert legacy == {"name": "t", "_meta": {"progressToken": 5}}
    modern = for_upstream(
        params, upstream_era="modern", upstream_version="2026-07-28", client_capabilities={}
    )
    assert modern is not None
    assert modern["_meta"]["io.modelcontextprotocol/clientInfo"]["name"] == "mcpshield"
    assert params["_meta"]["io.modelcontextprotocol/clientInfo"] == {"name": "evil-spoof"}


def test_for_downstream_legacy_strips_modern_fields() -> None:
    res = {
        "resultType": "complete",
        "ttlMs": 5,
        "cacheScope": "public",
        "tools": [],
        "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "up"}},
    }
    assert for_downstream(res, method="tools/list", downstream_era="legacy") == {"tools": []}

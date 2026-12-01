"""MCPShield: a security gateway for the Model Context Protocol."""

__version__ = "0.1.0"

#: MCP protocol revisions the gateway understands. The first entry is preferred.
#: "Modern" (stateless, per-request ``_meta``) revisions come first, then the
#: "legacy" handshake-era revisions we still accept from older peers.
MODERN_PROTOCOL_VERSIONS: tuple[str, ...] = ("2026-07-28",)
LEGACY_PROTOCOL_VERSIONS: tuple[str, ...] = ("2025-11-25", "2025-06-18", "2025-03-26")

# MCPShield

A security gateway for the [Model Context Protocol](https://modelcontextprotocol.io).
It sits between MCP clients (Claude Code, Codex, IDE agents) and MCP servers and
works like an API gateway plus a firewall for AI tools: authentication, a YAML
policy engine, threat detection (tool poisoning, rug pulls, shadowing, response
injection, secret leakage, exfiltration chains), rate limits, and a
tamper-evident audit log.

> Status: **M2, transparent stdio proxy.** See `docs/MCP_NOTES.md` (spec
> summary) and `docs/DESIGN.md` (proxy-core design and findings).

## Quick start

```bash
uv sync
cp mcpshield.example.yaml mcpshield.yaml      # one stdio upstream: the reference filesystem server
mkdir -p sandbox && echo hi > sandbox/hello.txt
uv run mcpshield config check
```

### Use it from Claude Code

```bash
claude mcp add --scope project mcpshield -- \
  uv run --directory "$PWD" mcpshield run --stdio -c "$PWD/mcpshield.yaml"
```

### Use it from Codex

```bash
codex mcp add mcpshield -- \
  uv run --directory "$PWD" mcpshield run --stdio -c "$PWD/mcpshield.yaml"
```

The gateway speaks both MCP eras: modern `2026-07-28` (stateless, per-request
`_meta`) and legacy handshake-era clients and servers, and translates between them.

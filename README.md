# MCPShield

A security gateway for the [Model Context Protocol](https://modelcontextprotocol.io).
It sits between MCP clients (Claude Code, Codex, IDE agents) and MCP servers and
works like an API gateway plus a firewall for AI tools: authentication, a YAML
policy engine, threat detection (tool poisoning, rug pulls, shadowing, response
injection, secret leakage, exfiltration chains), rate limits, and a
tamper-evident audit log.

> Status: **M1, skeleton.** See `docs/MCP_NOTES.md` (spec summary) and
> `docs/DESIGN.md` (proxy-core design).

```bash
uv sync
cp mcpshield.example.yaml mcpshield.yaml
uv run mcpshield config check
```

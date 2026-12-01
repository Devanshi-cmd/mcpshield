# MCPShield

A security gateway for the [Model Context Protocol](https://modelcontextprotocol.io).
It sits between MCP clients (Claude Code, Codex, IDE agents) and MCP servers and
works like an API gateway plus a firewall for AI tools: authentication, a YAML
policy engine, threat detection (tool poisoning, rug pulls, shadowing, response
injection, secret leakage, exfiltration chains), rate limits, and a
tamper-evident audit log.

> Status: **M4, multi-upstream gateway with auth and a YAML policy engine.**
> See `docs/MCP_NOTES.md` (spec summary), `docs/DESIGN.md` (design and
> findings) and `docs/POLICY.md` (policy reference).

## Quick start

```bash
uv sync
cp mcpshield.example.yaml mcpshield.yaml      # one stdio upstream: the reference filesystem server
mkdir -p sandbox && echo hi > sandbox/hello.txt
uv run mcpshield config check
```

### Policies

Deny-by-default YAML rules on identity, upstream, tool, arguments and time,
with `allow`, `deny` (reason returned to the client), `require_approval`
(a human approves from the CLI) and `redact` (mask data in responses).
Reloaded on save.

```bash
uv run mcpshield policy test policies/tests/default.yaml   # policy-as-code tests
uv run mcpshield approvals list                            # calls waiting for a human
uv run mcpshield approvals approve <id>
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

### Serve over HTTP

```bash
uv run mcpshield keys new --identity ci-bot      # prints the key once + the hash for config
# put the hash under auth.api_keys, then:
uv run mcpshield run --http                      # http://127.0.0.1:8765/mcp
```

Every upstream's tools appear under its name: `filesystem__read_text_file`,
`memory__create_entities`, so two servers can never shadow each other.

The gateway speaks both MCP eras: modern `2026-07-28` (stateless, per-request
`_meta`) and legacy handshake-era clients and servers, and translates between them.

# MCPShield

A security gateway for the [Model Context Protocol](https://modelcontextprotocol.io).
It sits between MCP clients (Claude Code, Codex, IDE agents) and MCP servers and
works like an API gateway plus a firewall for AI tools: authentication, a YAML
policy engine, threat detection (tool poisoning, rug pulls, shadowing, response
injection, secret leakage, exfiltration chains), rate limits, and a
tamper-evident audit log.

> Status: **M8, gateway with auth, policy, threat detection, an attack lab, a hash-chained audit log, rate limits and a dashboard.**
> See `docs/MCP_NOTES.md` (spec summary), `docs/DESIGN.md` (design and
> findings), `docs/POLICY.md` (policy reference) and `docs/DETECTORS.md`.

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

### Threat detection

Tool poisoning (including hidden Unicode, tag smuggling, homoglyphs and
base64), rug pulls (SHA-256 pins plus quarantine with a diff), cross-server
shadowing, response injection, DLP on arguments and results, and
exfiltration chains.

```bash
uv run mcpshield scan .mcp.json          # static scan of any MCP client config
uv run mcpshield tools list              # pins and quarantine
uv run mcpshield tools diff evil__add
uv run mcpshield tools approve evil__add
```

### Audit log, rate limits, dashboard

Every decision is written to a SQLite audit log. Each record holds the hash
of the one before it, so any edit or deletion is detectable. Secrets are
masked before anything is written.

Token-bucket rate limits can apply per client, per upstream and per tool.

The dashboard shows a live feed, an approval queue with one-click
approve/deny and side-by-side diffs for changed tools, detections with
their evidence highlighted, upstream health, and per-client usage graphs.

```bash
uv run mcpshield audit verify            # detects edited or deleted records
uv run mcpshield audit export -o audit.jsonl
uv run mcpshield dashboard               # or served by `mcpshield run` (login URL in the log)
```

### How it works (animated)

The dashboard's **How it works** tab explains MCPShield visually with nine
scripted scenarios:

1. normal call
2. tool poisoning
3. rug pull
4. shadowing
5. response injection
6. secret leak (DLP)
7. exfiltration chain
8. human approval
9. audit hash chain

You can play, pause and step through each one, scrub the timeline, and
change the speed from 0.25× to 4×. A narration panel explains each step,
and an inspector shows the real JSON-RPC messages. A **Live** toggle
animates real traffic from the audit log.

Scenarios are JSON timelines in `mcpshield/dashboard/static/scenarios/`, so
adding one needs no engine changes.

### Attack lab

Seven malicious (harmless) servers attack a real Claude Haiku 5.5 agent, once
with the gateway OFF and once ON. See `attacks/README.md`.

```bash
export ANTHROPIC_API_KEY=...
uv run mcpshield demo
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

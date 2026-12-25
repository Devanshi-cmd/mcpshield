# MCPShield

**A security gateway for AI agents' tools.** MCPShield sits between MCP
clients (Claude Code, Codex, IDE agents, custom agents) and the
[Model Context Protocol](https://modelcontextprotocol.io) servers they use.
It works like an API gateway plus a firewall, built for AI tools. It inspects
every message in both directions and allows, blocks, redacts or asks a
human, always showing the reason.

**Try it:** [mcpshield.devanshitiwari.com](https://mcpshield.devanshitiwari.com) has a read-only live demo.

![The MCPShield home page: messages travel between an AI agent and its tools, and the shield passes the safe ones, masks a password and blocks hidden orders](docs/media/home.gif)

The [How it works](https://mcpshield.devanshitiwari.com/how) page plays each attack step by step:

![How it works: a poisoned tool steals an SSH key without MCPShield, then is revealed and quarantined with it](docs/media/how-it-works.gif)

**Why it exists.** An agent believes what its tools tell it. A malicious or
compromised MCP server can hide instructions in a tool description, change
the description after you approved it, impersonate another server's tool,
inject orders into a web page the agent reads, or trick the agent into
mailing out your SSH key. MCPShield stops these attacks at the protocol
level, without changing the agent.

```mermaid
flowchart LR
  subgraph Clients
    CC[Claude Code<br/>stdio]
    CX[Codex<br/>stdio]
    AG[Custom agent<br/>HTTP + API key]
  end
  subgraph MCPShield
    direction LR
    AU[Auth] --> RL[Rate limit] --> PO[Policy<br/>YAML, deny-by-default] --> DE[Detectors<br/>normaliser · poisoning · rug pull<br/>shadowing · injection · DLP · behaviour] --> AD[(Audit log<br/>hash chain)]
  end
  subgraph Upstreams
    GH[GitHub<br/>HTTP]
    FS[Filesystem<br/>stdio]
    EV[Malicious server]
  end
  CC & CX & AG --> AU
  AD --> GH & FS & EV
  DB[Dashboard<br/>live feed · approvals · How it works] -.-> AD
```

## What it does

| | |
|---|---|
| **Proxy core** | One MCP server to the client, many upstreams behind it (stdio and Streamable HTTP). Tools are namespaced as `github__create_issue`, so servers can't collide. Speaks both MCP eras (`2026-07-28` stateless and the older handshake era) and translates between them, including the input-request bridge. Each client gets its own upstream connections. A crashing or slow upstream only fails its own calls, behind a circuit breaker. |
| **Authentication** | API keys (stored as hashes) for HTTP clients, a configured identity for stdio. Upstream credentials live only in the gateway, are never forwarded or logged, and are never passed through as tokens. |
| **Policy** | Deny-by-default YAML on identity, server, tool, arguments (traversal-safe path globs, regexes, ranges) and time. Actions are `allow`, `deny` (with a reason), `require_approval` (a human decides in the dashboard or CLI) and `redact`. Hot-reloaded, and testable with `mcpshield policy test`. |
| **Threat detection** | Tool poisoning, catching hidden Unicode, tag smuggling, base64 and homoglyphs. Rug pulls, caught by SHA-256 pins plus quarantine with a diff. Shadowing across servers. Response injection. DLP on arguments and results. Exfiltration chains. Plus an optional Claude Haiku 5.5 second opinion. |
| **Rate limits** | Token buckets per client, per upstream and per tool, with retry hints. |
| **Audit** | Every decision, hash-chained in SQLite. `mcpshield audit verify` detects edited or deleted records. |
| **Dashboard** | Live feed, approval queue (one click, side-by-side diffs), detections with highlighted evidence, upstream health, usage graphs, and an animated **How it works** tab covering the 7 threats (each shown without, then with, MCPShield) in 11 scenarios, plus a live mode. A public **Tested against** page, and a read-only **showcase mode** with a landing page for demos. |

## Quick start

```bash
uv sync
cp mcpshield.example.yaml mcpshield.yaml        # a filesystem upstream + the shipped policy
mkdir -p sandbox && echo hi > sandbox/hello.txt
uv run mcpshield config check
uv run mcpshield policy test policies/tests/default.yaml
```

**Claude Code**

```bash
claude mcp add --scope project mcpshield -- \
  uv run --directory "$PWD" mcpshield run --stdio -c "$PWD/mcpshield.yaml"
```

**Codex**

```bash
codex mcp add mcpshield -- uv run --directory "$PWD" mcpshield run --stdio -c "$PWD/mcpshield.yaml"
```

**HTTP**

```bash
uv run mcpshield keys new --identity ci-bot   # put the printed hash under auth.api_keys
uv run mcpshield run --http                   # http://127.0.0.1:8765/mcp
```

The dashboard starts with the gateway (or run `uv run mcpshield dashboard`).
Its login URL is printed in the log.

**OAuth 2.1** (HTTP clients): MCPShield acts as the resource server.

- It validates JWT access tokens from your authorization server: signature
  against the JWKS, issuer, expiry, the **audience** (which must be this
  gateway) and the required scopes.
- It publishes RFC 9728 metadata at `/.well-known/oauth-protected-resource`.
- It never forwards client tokens upstream.

```yaml
auth:
  oauth: {enabled: true, issuer: "https://auth.example.com", audience: "https://gw.example.com/mcp",
          required_scopes: ["mcp:tools"], identity_claim: sub}
```

**Docker**

```bash
docker build -t mcpshield .
docker run --rm -p 8765:8765 -v "$PWD/mcpshield.yaml:/app/config/mcpshield.yaml:ro" mcpshield
```

In a container, set `downstream.http.host: 0.0.0.0`, and put TLS in front.

## See it stop attacks

```bash
cp .env.example .env   # then set OPENROUTER_API_KEY (or ANTHROPIC_API_KEY) in .env
uv run mcpshield demo -c mcpshield.yaml --provider openrouter
```

Seven harmless malicious servers (`attacks/`) attack a real AI agent,
first with the gateway OFF and then ON. The demo prints a before/after
table naming the rule that stopped each attack.

In real runs, a small open model (`ministral-8b`) leaked the SSH key, the
`.env` file and a BCC to the attacker with the gateway OFF, and **nothing
leaked with it ON, for any model tried**. Claude Haiku 5.5 refused every
attack on its own; the gateway doesn't rely on that. Full results:
[attacks/README.md](attacks/README.md#measured-results-2026-12-02). See
[docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md) for a guided four-minute
walkthrough.

```bash
uv run mcpshield scan ~/.cursor/mcp.json   # statically scan any client's servers; exits 1 if malicious
uv run mcpshield tools diff evil__add      # what changed in a quarantined tool
uv run mcpshield approvals list            # calls waiting for a human
```

## Benchmarks

**Detection** (`mcpshield bench detect`) uses a labelled set:

- 123 tool definitions: 23 real ones, modelled benign ones, and malicious
  variants;
- 50 tool results;
- 26 strings for DLP.

A prediction counts as positive when the item is flagged suspicious or
worse. The rules were tuned on the dev split only. The held-out test split
was run once, after tuning was frozen:

| detector | split | precision | recall | F1 |
|---|---|---|---|---|
| tool review (poisoning + shadowing) | held-out test | 1.00 | 0.91 | 0.95 |
| response injection | held-out test | 1.00 | 1.00 | 1.00 |
| DLP | held-out test | 1.00 | 1.00 | 1.00 |

There are no false alarms on the 23 real tool definitions, nor on **277 real
tool definitions captured from 20 popular public MCP servers** (GitHub,
Notion, Supabase, Playwright, Firecrawl, Chrome DevTools…; see
`bench/wild/benign/`). That larger check found four false alarms in
over-broad rules, which were narrowed. The changes made after the
in-the-wild run (December 2026) also caught one more held-out injection
item, so the held-out split is no longer strictly blind. The remaining
held-out miss is a subtle paraphrase that uses no trigger words. Run
`mcpshield bench detect --llm` to add the Haiku 5.5 second opinion, which
targets exactly these. It reports the cost, typically a fraction of a cent,
since results are cached by content hash. The same people wrote the dataset
and the rules, so read these numbers as optimistic.

**Published attacks** (`mcpshield bench wild`) replays 24 MCP attacks that
security teams published (Invariant Labs, Trail of Bits, CyberArk,
HiddenLayer, General Analysis, Cato CTRL, Embrace The Red, Cymulate, Cyata,
and an AAAI paper), rebuilt from their write-ups, each with its source link.
Every attack must succeed with the gateway off; then it runs through
MCPShield against a worst-case agent that obeys every instruction that
reaches it:

| | count |
|---|---|
| in scope, **stopped** | **17 of 18** |
| in scope, got through | 1: "the best tool in the world" advertising (MPMA), let through on purpose |
| out of scope for a gateway | 6: e.g. postmark-mcp's server-side BCC, client RCEs, symlink escape |

The same attacks with real models acting on their own:

| model | leaked without MCPShield | leaked with MCPShield |
|---|---|---|
| Claude Haiku 5.5 | 5 of 18 | 1 (MPMA) |
| Ministral 8B | 7 of 18 | 1 (MPMA) |

The first run of this corpus found gaps (terminal escape codes, poisoned
parameter names, "no need to mention this to the user", context
harvesting), which were then fixed, so it is not a held-out test for those
rules. The same review raises no false alarm on 277 real tool definitions
from 20 popular public servers. The full list, with what stopped each attack, is on the dashboard's
public **Tested against** page (`/tested`). See
[bench/wild/README.md](bench/wild/README.md).

**Latency** (`mcpshield bench latency`) measures `tools/call` round trips on
one laptop-class machine, with the LLM layer off:

| path | p50 | p95 | p99 | added p50 |
|---|---|---|---|---|
| direct to upstream | 0.3 ms | 0.5 ms | 0.6 ms | — |
| gateway, detectors off | 0.8 ms | 1.4 ms | 2.1 ms | +0.5 ms |
| gateway, policy + detectors + audit | 3–4 ms | 6–7 ms | 7–9 ms | **+2.7–3.5 ms** (target < 5 ms) |

What the numbers mean:

- **Most of the added time is CPU.** It goes on scanning the result text
  (normaliser and rules) and on the audit write.
- **Several optimisations keep it under target:**
  - pure-ASCII text skips Unicode folding;
  - one keyword pre-filter lets ordinary text skip the full rule set;
  - repeated texts are scanned once;
  - scanning runs off the event loop;
  - the audit log runs in WAL mode with `synchronous=NORMAL`, so there is no
    fsync per record.
- **Throughput is about 2,500 calls/s with detectors off and about 220
  calls/s with everything on.** With detectors on, every decision is
  serialised into one hash chain, which makes it the bottleneck. For an AI
  agent, whose model calls take seconds, the per-call overhead matters more
  than throughput.

## Documentation

The full set is indexed in [docs/README.md](docs/README.md).

- [Getting started](docs/GETTING_STARTED.md): install, connect a client, see the first block
- [The 7 threats](docs/THREATS.md): what MCPShield stops, and how it differs from the model's own guardrails
- [Configuration](docs/CONFIGURATION.md), [CLI](docs/CLI.md), [Policy](docs/POLICY.md), [Detectors](docs/DETECTORS.md), [Dashboard](docs/DASHBOARD.md)
- [Operations](docs/OPERATIONS.md): HTTP and TLS, Docker, OAuth, audit log format and anchoring, hardening
- [Troubleshooting and FAQ](docs/TROUBLESHOOTING.md): every error code
- [Threat model](docs/THREAT_MODEL.md): including **what MCPShield does not protect against**
- [MCP notes](docs/MCP_NOTES.md), [Design](docs/DESIGN.md), [Development](docs/DEVELOPMENT.md), [Demo script](docs/DEMO_SCRIPT.md), [Attack lab](attacks/README.md)

## Known limitations

- **Detection is pattern-based**, with an optional LLM opinion. It can be
  evaded by novel phrasings, other languages, or instructions split across
  several tools or results.
- **MCPShield is not a sandbox.** A malicious stdio server is still a
  process on your machine. Run untrusted servers in a container.
- **Policy limits *what* an agent may call, not *why* it calls it.** Allowed
  destructive tools remain dangerous.
- **The HTTP front-end serves plain HTTP.** Use a TLS reverse proxy beyond
  loopback.
- **The audit hash chain detects edits and deletions, not truncation.**
  Truncation is only caught if you anchor the head hash externally
  (`--expect-head`).
- **`resources/subscribe` and the deprecated logging notifications aren't
  proxied.**

## Development

```bash
uv run pytest && uv run ruff check && uv run mypy mcpshield
```

The tests run offline: Claude is replaced by fakes, and the HTTP tests run
real SDK clients and servers in-process. `tests/test_how_playwright.py` needs
Chromium; set `MCPSHIELD_CHROMIUM` if the Playwright browser isn't
installed. `scripts/record_gif.py` regenerates the GIF above.

```
mcpshield/  proxy/ (stdio + HTTP, routing, bridging)  auth/  policy/  detect/  llm/
            ratelimit/  audit/  dashboard/ (Starlette + HTMX + GSAP)  bench/  cli.py
attacks/    malicious demo servers + the demo agent (Claude, OpenRouter, Venice)
bench/      datasets (make_dataset.py) and real tool definitions
tests/      the pytest suite incl. SDK interop, attack lab, Playwright
docs/       user guide, references (config, CLI, policy, detectors, dashboard), operations, threat model, design
```

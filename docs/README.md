# MCPShield documentation

Start with **Getting started**. Read **The 7 threats** to understand what
MCPShield protects you from, and **Threat model** for what it doesn't.

## Using MCPShield

| document | for | contents |
|---|---|---|
| [GETTING_STARTED.md](GETTING_STARTED.md) | Everyone | Install, configure, connect Claude Code or Codex, first blocked attack |
| [THREATS.md](THREATS.md) | Everyone | The 7 threats: the attack, why model guardrails miss it, what MCPShield does |
| [CONFIGURATION.md](CONFIGURATION.md) | Operators | Every `mcpshield.yaml` setting, with defaults and limits |
| [POLICY.md](POLICY.md) | Operators | The policy language: matching, argument constraints, actions, testing |
| [DETECTORS.md](DETECTORS.md) | Operators, security | Each detector, its rule ids, and how it scores |
| [CLI.md](CLI.md) | Operators | Every `mcpshield` command and option |
| [DASHBOARD.md](DASHBOARD.md) | Operators | Each tab, approvals, How it works and live mode, the public *Tested against* page, read-only showcase mode, endpoints, writing scenarios |
| [OPERATIONS.md](OPERATIONS.md) | Operators | Deployment (stdio, HTTP, TLS, Docker), auth, data files, audit log format and anchoring, monitoring, tuning, hardening |
| [TROUBLESHOOTING.md](TROUBLESHOOTING.md) | Everyone | Error codes, common problems, FAQ |

## Background and design

| document | contents |
|---|---|
| [THREAT_MODEL.md](THREAT_MODEL.md) | Trust boundaries, attackers, assets, defences, and **what MCPShield does not protect against** |
| [MCP_NOTES.md](MCP_NOTES.md) | The MCP specification (2026-07-28 and legacy) as it matters to a gateway |
| [DESIGN.md](DESIGN.md) | Proxy internals: raw JSON-RPC vs SDK, per-client upstreams, era bridging, HTTP front-end |
| [DEVELOPMENT.md](DEVELOPMENT.md) | Repository layout, architecture, tests, how to add rules, scenarios and attacks |
| [DEMO_SCRIPT.md](DEMO_SCRIPT.md) | A four-minute guided demo |
| [../attacks/README.md](../attacks/README.md) | The attack lab |
| [../bench/wild/README.md](../bench/wild/README.md) | The in-the-wild corpus: 24 published MCP attacks replayed against the gateway, and 277 real tools checked for false alarms |

# MCPShield proxy-core design

Spec basis: MCP `2026-07-28` (modern, stateless) + legacy handshake-era peers.
See [MCP_NOTES.md](MCP_NOTES.md).

## SDK vs raw JSON-RPC (why the proxy core is raw)

The build prompt asks for the official SDK on both sides, with raw JSON-RPC
only where the SDK can't intercept what we need. M2 found three such places,
all in the message path:

1. **The typed models drop unknown fields.** `mcp_types` models use pydantic's
   default `extra="ignore"`, so a typed round-trip through `Server`/`ClientSession`
   silently removes vendor fields, unknown `_meta`, new spec fields and
   extension data. A proxy built that way is not transparent, and a security
   gateway must forward exactly what it inspected.
2. **`mcp.client.stdio` always merges `HOME, LOGNAME, PATH, SHELL, TERM, USER`**
   into the child environment, which breaks rule 5 ("only variables listed
   in config are passed").
3. **Both SDK stdio readers buffer a line with no size limit**, which breaks
   rule 4 (message size cap).

So `mcpshield/proxy/` works on raw JSON objects over its own size-capped
newline framing (`framing.py`, `transports.py`). Where the SDK is still used:
`mcp_types` for typed *reads*, the Streamable HTTP client transport for HTTP
upstreams (M3; it yields raw-dict JSON-RPC envelopes), `MCPServer` for the
attack-lab servers, and `mcp.Client` in the demo agent.

## Findings from real clients (M2)

| Peer | Era observed |
|---|---|
| Claude Code 2.1.325 | **modern** (`2026-07-28`); opens `subscriptions/listen` if `listChanged` is advertised |
| Codex CLI 0.172.0 (rmcp) | **legacy** (`initialize` handshake); works end to end through the gateway |
| `@modelcontextprotocol/server-filesystem` 2.4.1 | **legacy** (`2025-11-25`); rejects `server/discover`, so the fallback is fast |

So the very first real deployment is a modern client in front of a legacy
server, and per-hop `_meta` translation is required from day one.
Claude Code waits only ~100 ms after SIGINT before sending SIGTERM. The gateway's
spec-compliant upstream shutdown (close stdin, wait, then signal) takes about
270 ms, so Claude Code logs "SIGINT failed", but the exit is still clean.

## Components

```
                         ┌────────────────────────────── MCPShield ──────────────────────────────┐
 Claude Code ─stdio──►   │ Downstream (SDK low-level Server; both eras)                          │
 Codex       ─stdio──►   │   │ RequestContext{identity, conversation, era, client caps, deadline}│
 HTTP agents ─HTTP───►   │   ▼                                                                   │
                         │ Pipeline:  auth → ratelimit → policy → detectors(in)                  │
                         │            → Router ──► ClientUpstreams[identity] ──► upstream        │
                         │            ◄── detectors(out) ◄── audit ◄─────────────────            │
                         │                                                                       │
                         │ UpstreamManager                                                       │
                         │   ClientUpstreams["alice"] = {github: conn, fs: conn, evil: conn}     │
                         │   ClientUpstreams["ci-bot"] = {github: conn, fs: conn}                │
                         └───────────────────────────────────────────────────────────────────────┘
```

## Client ↔ upstream mapping (decided: always per-client)

- MCP `2026-07-28` has no protocol sessions, so the unit of isolation is the
  **authenticated client identity** (stdio: configured identity; HTTP: API key
  → identity; later OAuth subject).
- `UpstreamManager` keeps `ClientUpstreams[identity]`: one connection per
  configured upstream, **created lazily** on first use, **reaped** after
  `idle_timeout_s`. stdio upstreams are separate child processes per client
  (clean env per `inherit_env`/`env`); HTTP upstreams get a separate client and
  connection pool per identity.
- Benefits: one client cannot observe or poison another's upstream state; a
  crashing upstream for one client cannot affect others; rug-pull detection
  still works because pins are global per (upstream, tool), not per client.
- Each connection is supervised: era detection (`server/discover` probe →
  `initialize` fallback, result cached per upstream config), restart with
  exponential backoff, circuit breaker after repeated crashes. Failures become
  `UPSTREAM_UNAVAILABLE` / `UPSTREAM_TIMEOUT` JSON-RPC errors for that call only.

## Conversation key (for behaviour detectors)

Not a protocol concept any more. MCPShield derives one per request:
stdio → the downstream connection; legacy HTTP → `Mcp-Session-Id`;
modern HTTP → identity + optional `X-MCPShield-Conversation` header, else
identity with a sliding time window.

## Aggregation and naming

- Tools / prompts are exposed as `<upstream>__<name>`; resources keep their URI
  but are routed by an internal URI→upstream map, with a namespaced URI scheme
  (`mcpshield://<upstream>/<urlencoded original>`) when two upstreams collide.
- Lists are merged in deterministic order (upstream name, then item name).
- Aggregated list results carry `cacheScope: "private"` (they vary by identity).
- Quarantined tools are omitted from `tools/list` and rejected on `tools/call`.
- `x-mcp-header` annotations on upstream tools are validated; invalid tools are dropped.

## Request flow

1. Transport layer enforces `max_message_bytes` *before* JSON parsing, and HTTP
   `Origin` + header/body consistency.
2. Downstream handler builds `RequestContext`, starts a deadline.
3. Pipeline stages run; any exception in a policy/detector stage ⇒ **deny**
   (`INTERNAL_FAIL_CLOSED`), logged.
4. Router resolves namespace → upstream, issues the call on the client's
   connection with a fresh request id; keeps `{upstream_id → downstream_id}`
   for cancellation and progress relay.
5. Response passes outbound detectors (injection, DLP, redaction), then audit.

## Server→client interactions

| Upstream era | Client era | Handling |
|---|---|---|
| modern (MRTR) | modern | Relay `InputRequiredResult` (inspect `inputRequests`) and the client's retry (inspect `inputResponses`); `requestState` passed through opaque. |
| legacy (server-initiated request) | legacy | Forward the request to the client whose in-flight call triggered it; inspect both ways. |
| legacy | modern | **Bridge** (M3): park the upstream call, return `input_required` with a *gateway-sealed* `requestState` (AEAD, bound to identity + tool + args digest + TTL) naming the parked call; on the retry, feed `inputResponses` to the parked upstream request and resume. Parked calls time out ⇒ upstream request answered with an error. |
| modern (MRTR) | legacy | **Bridge** (M3): gateway receives `InputRequiredResult`, issues real `elicitation/create` / `sampling/createMessage` requests to the legacy client, then retries upstream with the answers. |

Everything in this table is inspected by the same detectors (an elicitation
message or a sampling prompt from a malicious server is an injection vector)
and audited.

## Notifications

- Progress: downstream `progressToken` is forwarded; upstream progress
  notifications are relayed on the originating request's stream.
- Cancellation: downstream cancel/stream close ⇒ upstream cancel.
- Change notifications: the gateway subscribes upstream (`subscriptions/listen`
  or legacy session notifications), re-fetches + re-checks changed lists
  (rug-pull pinning) and only then notifies downstream listeners.

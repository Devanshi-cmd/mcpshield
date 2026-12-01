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
newline framing (`framing.py`, `transports.py`). The HTTP upstream transport
(`http_client.py`, httpx) is raw for the same reasons: the SDK's
`streamable_http_client` yields typed messages and doesn't cap JSON bodies.

Where the SDK *is* used:
- the HTTP front-end validates every modern request with the SDK's own
  envelope/header ladder (`mcp.shared.inbound.classify_inbound_request`,
  `find_duplicated_routing_header`), so it rejects exactly what a compliant
  server rejects;
- `x-mcp-header` validation and `Mcp-Param-*` mirroring
  (`find_invalid_x_mcp_header`, `x_mcp_header_map`, `mcp_param_headers`) and
  the `Mcp-Name` header codec;
- tests run the real SDK on both sides: `MCPServer` (Streamable HTTP, both
  eras) as an upstream, and `mcp.Client` (modern and legacy modes) against
  the gateway's HTTP endpoint;
- `MCPServer` for the attack-lab servers and `mcp.Client` in the demo agent.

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

## Circuit breaker and idle reaping

Per client and upstream: after `limits.breaker_threshold` consecutive
failures (failed start, or a connection that died unexpectedly), calls fail
fast with `UPSTREAM_UNAVAILABLE` + `retryAfterMs` for
`breaker_cooldown_s`, doubling on each further failure (cap 10 min). A
successful call resets it. Connections with no calls, no listeners and no
use for `idle_timeout_s` are closed by a reaper; the next call reconnects.

## Aggregation and naming

- Tools / prompts are exposed as `<upstream>__<name>`; resources keep their URI
  but are routed by an internal URI→upstream map, with a namespaced URI scheme
  (`mcpshield://<upstream>/<urlencoded original>`) when two upstreams collide.
- Lists are merged in deterministic order (upstream name, then item name).
  The gateway collects *all* pages from each upstream (bounded by
  `max_list_pages`/`max_list_items`) and returns complete lists, so it never
  issues cursors. List-level extension fields can't survive a merge of
  several upstreams' lists and are dropped; item-level fields are kept.
- Items are **dropped, never repaired**: tool/prompt names outside the spec
  charset `[A-Za-z0-9_.-]{1,128}` (a homoglyph trick), namespaced names over
  128 chars, tools with invalid `x-mcp-header` annotations. A call can only
  target an item the client could have seen in a list.
- An upstream that is down contributes nothing to lists (the others still
  work); calls to it get an explicit error.
- Aggregated list results carry `cacheScope: "private"` (they vary by identity).
- Quarantined tools are omitted from `tools/list` and rejected on `tools/call`.
- `x-mcp-header` annotations on upstream tools are validated; invalid tools are
  dropped. For HTTP upstreams the gateway mirrors annotated arguments into
  `Mcp-Param-*` headers, and always sets `Mcp-Method`/`Mcp-Name` from the body
  it actually sends.
- Upstream `instructions` (initialize/discover) are never relayed: they are
  untrusted text aimed at the model.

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
| legacy (server-initiated request) | legacy | Forward the request to the client whose in-flight call triggered it (gateway-assigned request id); inspect both ways. |
| legacy | modern | **Bridge**: park the upstream call, return `input_required` with a *gateway-sealed* `requestState` naming the parked call; on the retry, feed `inputResponses` to the parked upstream request and resume. Parked calls expire after `parked_call_ttl_s` ⇒ upstream request answered with an error. |
| modern (MRTR) | legacy | **Bridge**: gateway receives `InputRequiredResult`, issues real `elicitation/create` / `sampling/createMessage` requests to the legacy client, then retries upstream with the answers (max 8 rounds). |

Sealed `requestState` = `mcpshield.v1.<payload>.<HMAC-SHA256>` with a random
per-process key. The payload is a random parked-call id, the client identity,
the upstream, a SHA-256 of method + target + arguments, and an expiry. It
holds no secrets, so integrity (HMAC) rather than encryption is what's needed.
A tampered state, a different identity, changed arguments or a second retry
are all rejected.

Which call does a legacy server request belong to? Over HTTP it arrives on
that call's SSE stream, so the association is exact. stdio carries no
association, so it goes to the oldest unfinished call on that upstream.

The gateway declares `elicitation` and `sampling` to upstreams on its
clients' behalf (per request for modern upstreams: the client's own
declaration, filtered to those two). It **never declares `roots`**:
answering `roots/list` with the client's workspace roots can silently widen
what a server lets itself access (the reference filesystem server replaces
its allowed directories with the client's roots).

Everything in this table is inspected by the same detectors (an elicitation
message or a sampling prompt from a malicious server is an injection vector)
and audited.

## Notifications

- Progress: downstream `progressToken` is forwarded; upstream progress
  notifications are relayed on the originating request's stream.
- Cancellation: downstream cancel/stream close ⇒ upstream cancel.
- Progress tokens are swapped for gateway-unique ones on the way up (two HTTP
  requests from one client may reuse a token) and swapped back on the way down.
- Change notifications: the gateway subscribes upstream (`subscriptions/listen`
  for modern upstreams, connection notifications / the GET stream for legacy
  ones), invalidates its cached list, runs the change hook (rug-pull re-check
  from M5) and only then notifies downstream listeners: modern clients on
  their `subscriptions/listen` stream (tagged with `subscriptionId`), legacy
  clients by push (stdio, or the legacy HTTP GET stream).
- `resources/subscribe` and `notifications/message` (deprecated logging) are
  not offered or relayed.

## HTTP front-end

- Check order, cheapest first, nothing parsed before authentication:
  Host + `Origin` (DNS rebinding; Host must be loopback when bound to
  loopback) → API key (`Authorization: Bearer`, compared against SHA-256
  hashes in constant time; no keys configured ⇒ every request refused) →
  body size → JSON → modern envelope and routing headers (SDK ladder).
- Answers are JSON unless something must be streamed first (progress, a listen
  stream, a server→client request for a legacy client); then SSE with 15 s
  keep-alive pings. A closed client stream cancels the request upstream.
- Legacy clients: `initialize` mints an `Mcp-Session-Id` bound to the
  authenticated identity (another identity's session id ⇒ 404), GET opens
  the push stream, DELETE ends the session; idle sessions expire after an hour.
- The listening socket is bound before anything starts, so a busy port is a
  clean startup error.

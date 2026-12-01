# MCP Notes — what MCPShield must speak

Researched 2026-12-01 against the **current spec revision `2026-07-28`**
(https://modelcontextprotocol.io/specification/2026-07-28) and the official
Python SDK **`mcp` 2.3.0** (https://py.sdk.modelcontextprotocol.io).

> **Headline:** `2026-07-28` made MCP *stateless*. The `initialize` handshake,
> protocol-level sessions (`Mcp-Session-Id`), server→client JSON-RPC requests,
> `ping`, and the HTTP GET stream are gone from the modern protocol. Older
> ("legacy", ≤ `2025-11-25`) peers still exist in the wild, so a gateway has to
> be **dual-era**. Several assumptions in the original build prompt
> (initialize/initialized, per-session routing of sampling requests) only
> apply to the legacy era — see §9.

---

## 1. Message shapes (JSON-RPC 2.0)

All messages are JSON-RPC 2.0. One message per stdio line / per HTTP POST body
(no batching in the modern transports).

**Request** — `id` is a string or integer, **never `null`**, unique among the
sender's outstanding requests.
```json
{"jsonrpc":"2.0","id":1,"method":"tools/call",
 "params":{"name":"get_weather","arguments":{"location":"NYC"},
           "_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28",
                    "io.modelcontextprotocol/clientInfo":{"name":"X","version":"1"},
                    "io.modelcontextprotocol/clientCapabilities":{}}}}
```

**Result** — must echo the `id`; `result.resultType` is now **required**:
`"complete"` or `"input_required"` (MRTR, §5). Absent ⇒ treat as `"complete"`
(legacy server). Unknown values ⇒ invalid.
```json
{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","content":[...],"isError":false,
 "_meta":{"io.modelcontextprotocol/serverInfo":{"name":"S","version":"1"}}}}
```

**Error** — `{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"...","data":...}}`.
`id` may be omitted only when the request id couldn't be read.

**Notification** — no `id`, receiver never responds.

### `_meta` — per-request protocol fields (replace the handshake)
| key | required | notes |
|---|---|---|
| `io.modelcontextprotocol/protocolVersion` | **yes** | missing ⇒ `-32602` (HTTP 400) |
| `io.modelcontextprotocol/clientCapabilities` | **yes** | server must not use undeclared caps ⇒ `-32021` |
| `io.modelcontextprotocol/clientInfo` | should | self-reported, **not for security decisions** |
| `io.modelcontextprotocol/logLevel` | no | replaces `logging/setLevel` |
| `io.modelcontextprotocol/serverInfo` | on results, should | self-reported |
| `io.modelcontextprotocol/subscriptionId` | on listen-stream notifications | |
| `progressToken`, `traceparent`/`tracestate`/`baggage` | no | progress, OpenTelemetry |

`_meta` keys whose prefix's 2nd label is `modelcontextprotocol` or `mcp` are reserved.

### Error codes
- Standard JSON-RPC: `-32700` parse, `-32600` invalid request, `-32601` method
  not found, `-32602` invalid params (now also *resource not found*), `-32603` internal.
- `-32000…-32019`: legacy implementation-defined; **new code must not use them**.
- `-32020…-32099`: **reserved for the MCP spec** — implementations must not invent codes here.
  Defined: `-32020` HeaderMismatch, `-32021` MissingRequiredClientCapability,
  `-32022` UnsupportedProtocolVersion (`data: {supported:[...], requested}`).
- New app-specific codes **should be outside `-32768…-32000`**.
  → MCPShield's own codes (policy deny, rate-limited, quarantined, upstream
  down…) will live in a private positive/negative range outside that block,
  e.g. `-31000…-31099`, with a machine-readable `data` object.

## 2. Lifecycle

### Modern (`2026-07-28`)
- **No handshake.** Every request carries version + capabilities in `_meta`;
  the server accepts/rejects each request independently.
- **`server/discover`** (servers MUST implement): returns `supportedVersions`,
  `capabilities`, `_meta.serverInfo`, optional `instructions`, plus cache hints
  `ttlMs`/`cacheScope`. Optional for clients; used as the stdio era probe.
- **Statelessness rules:** servers must not infer context from earlier
  requests on the same connection; a stdio process is *not* a session; any
  cross-call state is an explicit handle passed as a tool argument.
- `tools/list` (etc.) **must not vary per connection** — it may vary by the
  *authorization* on the request. (Good for us: per-client filtered views are
  legitimate.)

### Legacy (≤ `2025-11-25`)
`initialize` (client sends version + caps + clientInfo) → server replies with
chosen version + caps + serverInfo → client sends `notifications/initialized`
→ normal operation. On HTTP the server may mint `Mcp-Session-Id`.

### Dual-era detection
- **stdio client:** send `server/discover` first. `DiscoverResult` or a
  recognized modern error (e.g. `-32022`) ⇒ modern. Any other error or a
  timeout ⇒ legacy, fall back to `initialize`. Must not key on one specific code.
- **HTTP client:** send a modern request; on `400`, inspect body — modern
  JSON-RPC error ⇒ modern; otherwise fall back to `initialize`
  (and maybe further to deprecated HTTP+SSE).
- **dual-era server:** a request with modern `_meta` is served statelessly; an
  `initialize` selects legacy semantics for that stdio process / HTTP session.
- Cache the era per server process / origin.

SDK: `Client(mode="auto")` (default) probes and falls back; `mode="legacy"`
forces the handshake; `mode="2026-07-28"` pins modern with no negotiation.
The SDK's `streamable_http_app()` serves both eras on one endpoint, routing on
the `MCP-Protocol-Version` header.

## 3. Transports

### stdio
- Client spawns the server; newline-delimited JSON-RPC on stdin/stdout; no
  embedded newlines; **nothing but MCP on stdout**; stderr is free-form logging.
- Server must not write *requests* to stdout (modern). Responses, request-scoped
  notifications (progress/message) and `subscriptions/listen` notifications
  (tagged with `subscriptionId`) share the channel.
- Cancellation: `notifications/cancelled` with the request id.
- Shutdown: close stdin → wait → SIGTERM → SIGKILL. On unexpected exit the
  client **should restart** the server; in-flight requests are lost and retryable.

### Streamable HTTP (modern)
- One MCP endpoint, **POST only** (GET/DELETE ⇒ 405 for modern-only servers).
- Each POST body = one request or notification. `Accept: application/json, text/event-stream`.
- Response: `application/json` (single object) or `text/event-stream`
  (request-scoped notifications, then the final response). `X-Accel-Buffering: no`.
  Notification POST ⇒ `202`.
- **Required headers:** `MCP-Protocol-Version` (must equal `_meta` version),
  `Mcp-Method`, `Mcp-Name` (for `tools/call`, `resources/read`, `prompts/get`;
  base64 sentinel `=?base64?…?=` for non-ASCII). Mismatch/missing ⇒
  `400` + `-32020`. Unknown method ⇒ `404` + `-32601`. Unknown version ⇒ `400` + `-32022`.
- `x-mcp-header` in a tool's `inputSchema` ⇒ client must mirror that argument
  into `Mcp-Param-{Name}`; servers validate header == body. Invalid
  annotations ⇒ client must drop that tool from `tools/list`.
  (**Gateway implication:** we must validate these annotations on upstream
  tools, and set the headers when calling HTTP upstreams.)
- Cancellation = **closing the SSE response stream**. No resumability
  (`Last-Event-ID` removed); a broken stream loses the request.
- Security: **validate `Origin`** (403 on invalid) against DNS rebinding;
  bind to 127.0.0.1 locally; authenticate.
- Intermediaries enforcing policy on mirrored headers should reject old/absent
  versions rather than trust unvalidated headers. MCPShield always parses
  the body, so it validates header↔body itself.

## 4. Server features (methods)

| method | notes |
|---|---|
| `server/discover` | §2 |
| `tools/list` | paginated (`cursor`/`nextCursor`), cacheable (`ttlMs`, `cacheScope`), **deterministic order recommended** |
| `tools/call` | `{name, arguments}` → `{content[], structuredContent?, isError}` or `InputRequiredResult` |
| `resources/list`, `resources/templates/list`, `resources/read` | read may return `InputRequiredResult`; not-found ⇒ `-32602` (accept legacy `-32002`) |
| `prompts/list`, `prompts/get` | get may return `InputRequiredResult` |
| `completion/complete` | argument completion |
| `subscriptions/listen` | §6 |

**Tool definition:** `name` (1–128 chars, `[A-Za-z0-9_.-]`, unique *per
server*), `title`, `description`, `inputSchema` (JSON Schema 2020-12 default;
any keywords allowed), `outputSchema`, `annotations` (**untrusted** unless
server trusted), `icons`.
The spec explicitly says aggregating proxies **should prefix tool names with a
server identifier** and must **not** rely on `serverInfo.name` for that.

**Content types:** `text`, `image`, `audio`, `resource_link`, embedded
`resource`; plus `structuredContent` (any JSON). All are scan targets.

**Errors:** protocol errors (unknown tool, malformed) = JSON-RPC error;
tool execution errors = result with `isError: true` (fed back to the model).

**JSON Schema safety:** never auto-dereference network `$ref`s; bound
composition depth/subschema count to avoid validator DoS.

## 5. Server→client interactions: Multi Round-Trip Requests (MRTR)

Modern servers **no longer send JSON-RPC requests** to clients. Instead a
`tools/call` / `prompts/get` / `resources/read` may return:
```json
{"resultType":"input_required",
 "inputRequests":{"github_login":{"method":"elicitation/create","params":{...}},
                  "q2":{"method":"sampling/createMessage","params":{...}}},
 "requestState":"<opaque, server-sealed>"}
```
The client gathers answers and **retries the original request with a new id**,
adding `inputResponses` (same keys) and echoing `requestState` byte-for-byte.
Rules relevant to us:
- `inputRequests` values must be `elicitation/create`,
  `sampling/createMessage` or `roots/list`, and only for capabilities the
  client declared.
- `requestState` is opaque to clients; servers must integrity-protect it and
  treat it as attacker-controlled.
- `inputResponses` must only go to the retry of *that* request.

**Gateway implication:** MRTR is just request/response, which is far easier to
proxy than legacy server-initiated requests. MCPShield forwards the
`InputRequiredResult` to the client after inspection (an
`elicitation/create` message or a `sampling/createMessage` prompt from a
malicious server is a prime injection vector), and inspects `inputResponses`
on the retry for DLP. The SDK exposes this via
`client.session.call_tool(..., allow_input_required=True)`.

**Elicitation** (form or URL mode) is the one non-deprecated client feature.
`notifications/elicitation/complete` and `elicitationId` were removed.

**Deprecated (still functional ≥ 12 months):** Sampling, Roots, Logging,
HTTP+SSE transport, DCR.

### Legacy era
Servers send real JSON-RPC requests (`sampling/createMessage`,
`elicitation/create`, `roots/list`) to the client mid-call, on the request's
SSE stream (HTTP) or the shared channel (stdio). A gateway must route these to
the downstream client whose call triggered them.

## 6. Notifications & subscriptions

- **Modern:** `subscriptions/listen` opens a long-lived stream; client opts
  into `toolsListChanged`, `promptsListChanged`, `resourcesListChanged`,
  `resourceSubscriptions:[uris]`. Server first sends
  `notifications/subscriptions/acknowledged` (with the honored subset), then
  `notifications/{tools,prompts,resources}/list_changed` and
  `notifications/resources/updated`, all tagged with
  `_meta.io.modelcontextprotocol/subscriptionId` (= the listen request's id).
  Ends by client cancel/close, server graceful `result`, or transport close.
- **Legacy:** `list_changed` notifications pushed on the session (GET SSE
  stream on HTTP), `resources/subscribe`/`unsubscribe`.
- **Progress:** request opts in with `_meta.progressToken`; server sends
  `notifications/progress` *on that request's stream only*.
- **Cancellation:** stdio ⇒ `notifications/cancelled{requestId}`; HTTP ⇒ close stream.
- **Removed:** `ping`, `logging/setLevel`, `notifications/roots/list_changed`.
- **Cache hints:** list results carry `ttlMs` + `cacheScope` (`public`/`private`).
  A gateway that filters per client must emit `cacheScope: "private"` on
  aggregated lists.

## 7. Authorization (HTTP transports only)

- Optional. stdio servers take credentials from the environment instead.
- MCP server = OAuth 2.1 **resource server**; client = OAuth 2.1 client.
- Server **must** publish Protected Resource Metadata (RFC 9728) and return
  `401` with `WWW-Authenticate: Bearer resource_metadata="…", scope="…"`.
- Client discovers the AS (RFC 8414 or OIDC discovery), registers via
  **Client ID Metadata Documents** (preferred), pre-registration, or DCR
  (deprecated), runs auth-code + **PKCE**, sends **`resource=` (RFC 8707)**
  on authorize and token requests, validates `iss` (RFC 9207).
- Every HTTP request carries `Authorization: Bearer …`; never in query string.
- Server **must validate audience** (token issued for *this* server), `401`
  on invalid/expired, `403 insufficient_scope` for step-up.
- **"MCP servers MUST NOT accept or transit any other tokens."** ⇒ **no token
  passthrough.** A gateway must never forward the client's token upstream;
  it uses its *own* upstream credentials (which is exactly MCPShield's design:
  upstream secrets live only in the gateway).

## 8. Security guidance worth enforcing in the gateway
- Tool descriptions/annotations are untrusted.
- Human in the loop for sensitive tools; show inputs before calls (exfil).
- Validate & sanitize tool outputs before they reach the LLM.
- Timeouts on every call; rate-limit invocations; audit-log tool usage.
- `clientInfo`/`serverInfo` are self-reported: never use them for authz.

## 9. Where the original build prompt conflicts with the current spec

| Prompt says | Current spec (`2026-07-28`) | What MCPShield does |
|---|---|---|
| "handle `initialize` correctly on both sides… `initialized`" | Handshake removed in modern era | Dual-era: modern per-request `_meta` + `server/discover`; legacy `initialize` supported for older peers |
| "Route server-to-client requests (sampling, elicitation) back to the right client session" | Replaced by MRTR (`InputRequiredResult` + retry); sampling & roots **deprecated** | MRTR relay + inspection is the primary path. Legacy server-initiated requests are supported where both sides are legacy (see design) |
| "pass `list_changed` notifications through" | Delivered only on `subscriptions/listen` streams (modern) | Gateway subscribes upstream, re-checks changed tools (rug-pull), and re-emits on downstream listen streams |
| "one client session maps to several upstream sessions" | There are no protocol sessions | Each authenticated client identity gets its **own** set of upstream connections (stdio processes spawned per client, HTTP clients per client), created lazily and reaped when idle. A *gateway-level* "conversation" key is still used for behaviour detection |
| (implicit) legacy upstream sampling/elicitation to a modern client | Different mechanisms per era | **Cross-era bridge**: park the upstream server-initiated request, return `input_required` downstream with a gateway-sealed `requestState`, resume on the client's retry (and the reverse direction) |
| "support cancellation and progress" | Same idea, transport-specific | Forward `progressToken` notifications; cancel upstream on downstream cancel/stream-close |
| Implicit: ping keep-alive | `ping` removed | Health checks use `server/discover` (modern) or `ping` (legacy) |
| Errors | New codes must avoid `-32000…-32099` | MCPShield codes in `-31000…-31099` |

# Configuration reference (`mcpshield.yaml`)

MCPShield reads one YAML file. By default this is `./mcpshield.yaml`; you
can set another with `-c PATH` or the `MCPSHIELD_CONFIG` environment
variable. Start from `mcpshield.example.yaml`, and validate after each
change:

```bash
uv run mcpshield config check -c mcpshield.yaml
```

## General rules

- **Unknown keys are errors.** A typo in a security setting
  (`alowed_origins`) must not be silently ignored, so every section
  rejects keys it doesn't know.
- **Relative paths resolve against the config file's directory,** not
  the directory you launched from. This covers `policy.file`,
  `audit.db_path`, `state.db_path` and `llm.cache_path`. stdio upstreams
  also *run* in that directory (or their `cwd`), so `./sandbox` means the
  same thing however the client starts the gateway.
- **Secrets come from the environment.** In `upstreams.*.env` and
  `upstreams.*.headers`, write `${VAR}`. The value is expanded from the
  *gateway's* environment at load time and held as a masked secret. It is
  never printed, logged, forwarded to clients or written to the audit log.
  If a referenced variable is missing, loading fails with an error that
  names the variable, never a value.
- **Errors never echo values.** Validation errors show only the path and
  the problem (`upstreams.github.url: url must be http:// or https://`).

## Full example

```yaml
version: 1

downstream:
  stdio: {enabled: true, identity: local}
  http:
    enabled: true
    host: 127.0.0.1
    port: 8765
    path: /mcp
    allowed_origins: []

auth:
  api_keys:
    - {id: ci-bot, identity: ci-bot, key_sha256: 3f1c…64 hex…}
  oauth: {enabled: false}

upstreams:
  filesystem:
    transport: stdio
    command: npx
    args: ["-y", "@modelcontextprotocol/server-filesystem", "./sandbox"]
    inherit_env: [PATH, HOME]
  github:
    transport: http
    url: https://api.githubcopilot.com/mcp/
    headers: {Authorization: "Bearer ${GITHUB_TOKEN}"}
    timeout_s: 30

limits: {max_message_bytes: 4194304, request_timeout_s: 60}
policy: {file: policies/default.yaml, hot_reload: true}
llm: {enabled: false, model: claude-haiku-5-5}
audit: {db_path: .mcpshield/audit.db, payloads: metadata}
state: {db_path: .mcpshield/state.db}
rate_limits:
  - {id: per-client, scope: client, rate: 20/s, burst: 40}
  - {id: email, scope: tool, match: "*__send_email", rate: 5/m}
detect:
  quarantine_new_tools: false
  injection: {on_malicious: block, on_suspicious: wrap}
  dlp: {arguments: redact, results: redact}
  behaviour: {action: block}
dashboard: {enabled: true, host: 127.0.0.1, port: 8766}
```

---

## `version`

| key | type | default | notes |
|---|---|---|---|
| `version` | `1` | `1` | The only supported value. |

## `downstream`: how clients reach the gateway

### `downstream.stdio`

The client starts `mcpshield run --stdio` as a subprocess and talks over
stdin/stdout. This is how Claude Code, Codex and most desktop clients
work.

| key | type | default | notes |
|---|---|---|---|
| `enabled` | bool | `true` | |
| `identity` | string | `local` | stdio has no transport authentication: whoever launched the process *is* this identity. Policies and rate limits use it. |

### `downstream.http`

Streamable HTTP for remote or shared clients. A single endpoint accepts
POST (JSON-RPC) and GET (server-sent events for `subscriptions/listen`
and legacy sessions).

| key | type | default | notes |
|---|---|---|---|
| `enabled` | bool | `false` | `mcpshield run --http` also starts it. |
| `host` | string | `127.0.0.1` | Loopback by default. Use `0.0.0.0` in a container, and put TLS in front. |
| `port` | int 1–65535 | `8765` | |
| `path` | string | `/mcp` | Must start with `/`. |
| `allowed_origins` | list of strings | `[]` | Browser `Origin` values allowed to call the gateway (DNS-rebinding protection). Requests **without** an Origin (non-browser clients) are allowed; any other Origin gets 403. |

Every HTTP request must authenticate, with an API key or OAuth.

## `auth`: who the HTTP clients are

### `auth.api_keys`

A list of keys. Only the **SHA-256** of each key is stored. Generate a key
with `mcpshield keys new --identity NAME`, give the printed key to the
client (`Authorization: Bearer <key>`), and paste the printed entry here.

| key | type | notes |
|---|---|---|
| `id` | string (1–64) | Unique; shown in logs. |
| `identity` | string (1–128) | The identity this key authenticates as. Policies match on it. |
| `key_sha256` | 64 hex chars | `mcpshield keys new` prints it. |

Comparison is constant-time. With **no keys and no OAuth**, every HTTP
request is rejected (`mcpshield run --http` warns about this).

### `auth.oauth`

MCPShield as an OAuth 2.1 **resource server** (the MCP authorization
spec). It validates JWT access tokens issued by your authorization
server, and **never forwards them upstream**: upstream credentials are
the gateway's own.

| key | type | default | notes |
|---|---|---|---|
| `enabled` | bool | `false` | |
| `issuer` | URL | — | Required. `iss` must equal it. |
| `audience` | URL | — | Required. This gateway's resource URL; tokens must carry it in `aud` (RFC 8707). |
| `jwks_url` | URL | discovered | Default: from the issuer's `/.well-known/oauth-authorization-server` or OpenID metadata. |
| `identity_claim` | string | `sub` | The claim used as the client identity. |
| `required_scopes` | list | `[]` | Every listed scope must be in the token's `scope`/`scp`. |
| `algorithms` | list | `RS256, ES256, PS256, EdDSA` | Allowed signature algorithms (`none` and HMAC are never accepted). |
| `leeway_s` | 0–600 | `60` | Clock skew allowance. |

The gateway publishes RFC 9728 metadata at
`/.well-known/oauth-protected-resource`. A 401 response carries
`WWW-Authenticate: Bearer resource_metadata="…"`, so clients can discover
the authorization server.

## `upstreams`: the MCP servers behind the gateway

A mapping from **name** to server. The name must match
`^[a-z][a-z0-9-]{0,31}$`, because it becomes the namespace prefix:
upstream `github` exposes `github__create_issue`.

**Every client gets its own connection** to each upstream. For stdio,
that means its own child process. Sessions, subscriptions and
server-side state never mix between users.

### Common keys

| key | type | default | notes |
|---|---|---|---|
| `transport` | `stdio` / `http` | — | Required. Selects the variant below. |
| `enabled` | bool | `true` | Disabled upstreams are skipped entirely. |
| `era` | `auto` / `modern` / `legacy` | `auto` | Protocol era. `auto` probes `server/discover` (2026-07-28) and falls back to the `initialize` handshake. |
| `timeout_s` | 0–3600 | `limits.request_timeout_s` | Per-call timeout for this upstream. |
| `idle_timeout_s` | > 0 | `600` | A client's connection is closed after this much inactivity, and reopened on demand. |

### `transport: stdio`

| key | type | default | notes |
|---|---|---|---|
| `command` | string | — | The executable (`npx`, `uvx`, `python`, an absolute path…). |
| `args` | list | `[]` | |
| `cwd` | path | config dir | Relative to the config file. |
| `inherit_env` | list of names | `[PATH, HOME]` | **Only** these gateway variables reach the child. Everything else (your cloud credentials, tokens, `SSH_AUTH_SOCK`…) is withheld. |
| `env` | map | `{}` | Extra variables. Values may use `${GATEWAY_VAR}`. |

### `transport: http`

| key | type | default | notes |
|---|---|---|---|
| `url` | `http(s)://…` | — | The server's MCP endpoint. |
| `headers` | map | `{}` | e.g. `Authorization: "Bearer ${GITHUB_TOKEN}"`. Values are secrets. |

Redirects are **not** followed, so a server can't bounce the gateway's
credentials to another host.

## `limits`

| key | default | range | meaning |
|---|---|---|---|
| `max_message_bytes` | 4 MiB | 1 KiB–256 MiB | Largest message in either direction. Larger ones fail with `-31020`. |
| `request_timeout_s` | 60 | (0, 3600] | Default per-call timeout (`-31011`). |
| `connect_timeout_s` | 20 | (0, 600] | Starting a stdio child or connecting to an HTTP upstream. |
| `max_in_flight_per_client` | 32 | 1–10000 | Concurrent requests per identity. |
| `breaker_threshold` | 3 | 1–100 | Consecutive failures (failed starts or crashes) of one upstream for one client before the circuit opens. |
| `breaker_cooldown_s` | 15 | (0, 600] | First cool-down. It doubles on each further failure, capped at 10 minutes. While the circuit is open, calls fail fast with `-31010`. |
| `parked_call_ttl_s` | 300 | (0, 3600] | How long a call parked by the cross-era input-request bridge waits for the client's retry. |
| `max_list_pages` / `max_list_items` | 50 / 5000 | | Pagination guard when collecting an upstream's full list. |

## `policy`

| key | default | notes |
|---|---|---|
| `file` | none | Path to the policy YAML. **With no file, every call is denied** (fail closed), and `run` warns about it. |
| `hot_reload` | `true` | The file is watched. Valid edits apply within about a second; an invalid edit is logged and the last good policy stays active. |

The policy language is documented in [POLICY.md](POLICY.md).

## `detect`

| key | default | values | meaning |
|---|---|---|---|
| `enabled` | `true` | | Turns off **all** detectors (policy, rate limits and audit still apply). |
| `quarantine_new_tools` | `false` | | Strict mode: every tool seen for the first time waits for approval. Otherwise the first sight pins the tool (trust on first use), unless it is flagged. |
| `poisoning.quarantine_at` | `malicious` | `suspicious`, `malicious` | Score at which a new or changed definition is quarantined. |
| `injection.on_malicious` | `block` | `block`, `wrap`, `flag` | What to do with a result that contains instructions for the model. |
| `injection.on_suspicious` | `wrap` | `block`, `wrap`, `flag` | |
| `dlp.arguments` | `redact` | `block`, `redact`, `flag` | Secrets in tool arguments (data leaving). |
| `dlp.results` | `redact` | `block`, `redact`, `flag` | Secrets in tool results (data coming back). |
| `behaviour.action` | `block` | `block`, `flag` | Exfiltration chains, data echo, bursts. |
| `behaviour.window_s` / `window_calls` | 600 / 20 | | How far back the conversation timeline looks. |
| `behaviour.burst_calls` / `burst_window_s` | 30 / 10 | | Burst rule: this many calls in this many seconds. |

Rule details are in [DETECTORS.md](DETECTORS.md).

## `rate_limits`

A list of token buckets. Every bucket that applies to a call must have a
token. If one is empty, the tokens already taken from the others are
refunded and the call fails with `-31005` and `data.retryAfterMs`.

| key | default | notes |
|---|---|---|
| `id` | — | Shown in errors and the audit log. |
| `scope` | — | `client` (one bucket per identity), `upstream` (per identity and upstream), `tool` (per identity and namespaced tool). |
| `match` | `*` | Glob on the identity, upstream name or namespaced tool name, depending on `scope`. |
| `rate` | — | `10/s`, `100/m`, `1000/h`, `5000/d` (also `sec`, `min`, `hour`, `day`). |
| `burst` | one period's worth | Bucket size. `rate: 5/m` with no burst holds 5 tokens. |
| `shared` | `false` | `true` drops the identity from the key: one bucket shared by every client (protects a fragile upstream). |

## `llm`: optional second opinion

| key | default | notes |
|---|---|---|
| `enabled` | `false` | Needs `ANTHROPIC_API_KEY` in the gateway's environment. |
| `model` | `claude-haiku-5-5` | |
| `cache_path` | `.mcpshield/llm_cache.db` | Verdicts are cached by the SHA-256 of the content, so each distinct text costs at most one call. |

The classifier sees untrusted text inside delimiters and must answer with
a fixed JSON schema. It only reviews items the rules did not flag, and it
can only *add* findings. If the API fails, the rules' verdict stands.

## `audit`

| key | default | notes |
|---|---|---|
| `db_path` | `.mcpshield/audit.db` | SQLite, hash-chained. See [OPERATIONS.md](OPERATIONS.md#audit-log). |
| `payloads` | `metadata` | `metadata`: who, what, decision, rule, reason, findings and latency. `full`: also the arguments and results, **redacted** (secrets masked by key name and by DLP) and size-capped. |

## `state`

| key | default | notes |
|---|---|---|
| `db_path` | `.mcpshield/state.db` | Approval requests, tool pins and upstream health snapshots. Shared by the gateway, the CLI and the dashboard. |

## `dashboard`

| key | default | notes |
|---|---|---|
| `enabled` | `true` | Started together with `mcpshield run`. |
| `host` | `127.0.0.1` | On loopback, requests with a non-loopback `Host` header are refused (DNS rebinding). |
| `port` | `8766` | |
| `token` | random per start | The access token. If unset, a new one is generated at each start and printed in the log as a login URL (`http://127.0.0.1:8766/?token=…`). Set it, preferably as `${MCPSHIELD_DASHBOARD_TOKEN}`, to keep it stable. A configured token is never printed: open `/?token=<your token>` yourself. |
| `public` | `false` | **Showcase mode.** Anyone may *view* the dashboard (the landing page, every tab, How it works), read-only: approving or denying still needs the token. Only for a dashboard whose audit log and state hold demo data, e.g. filled by `mcpshield bench wild --record DIR`. See [DASHBOARD.md](DASHBOARD.md#showcase-mode). |
| `public_url` | none | The address people use behind a reverse proxy, e.g. `https://mcpshield.example.com`. Its host is accepted alongside loopback, its origin may post approvals, and the login cookie is marked `Secure` when it is https. |

## Environment variables

Every `mcpshield` command loads `./.env` (from the directory it runs in)
before anything else. Copy `.env.example` to `.env` and fill it in.
Variables already set in your shell take precedence, empty values are
ignored, and values are never printed. `.env` is git-ignored and kept out
of the Docker image.

| variable | used by |
|---|---|
| `MCPSHIELD_CONFIG` | Default for `-c/--config` in every command. |
| `ANTHROPIC_API_KEY` | `llm.enabled`, `mcpshield demo` (default provider), `mcpshield bench detect --llm`. |
| `OPENROUTER_API_KEY` | `mcpshield demo --provider openrouter`. |
| `VENICE_API_KEY` | `mcpshield demo --provider venice`. |
| `MCPSHIELD_CHROMIUM` | Tests and `scripts/record_gif.py`: a Chromium binary for Playwright. |
| anything referenced as `${VAR}` | Upstream `env` / `headers`, `dashboard.token`. |

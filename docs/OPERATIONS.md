# Operating MCPShield

This guide covers deploying, securing, monitoring and maintaining the
gateway. For each setting, see [CONFIGURATION.md](CONFIGURATION.md).

## Deployment patterns

### 1. Local, one user (stdio)

This is the most common setup. The MCP client (Claude Code, Codex, Claude
Desktop, Cursor…) launches `mcpshield run --stdio` as a subprocess:

- the gateway launches the upstream servers as **its** children, with a
  minimal environment;
- the dashboard runs on `127.0.0.1:8766`;
- the identity is `downstream.stdio.identity` (default `local`).

```
Claude Code ──stdio──► mcpshield ──stdio──► filesystem server
                                 └─HTTPS──► GitHub MCP (token held by the gateway)
```

Each client launch starts its own gateway process. They share the audit
and state databases, so **one dashboard shows them all**, and approvals
work across them. SQLite in WAL mode with `BEGIN IMMEDIATE` keeps the
shared hash chain consistent.

### 2. Shared gateway (HTTP)

One gateway serves several clients or machines over Streamable HTTP:

- each client authenticates with its own API key, or an OAuth token;
- each identity gets its own upstream connections;
- policies and rate limits apply per identity.

```bash
uv run mcpshield keys new --identity alice     # once per client
uv run mcpshield run --http                     # 127.0.0.1:8765/mcp
```

**Beyond loopback, always put TLS in front.** The gateway serves plain
HTTP. Example with Caddy:

```
gw.example.com {
    reverse_proxy 127.0.0.1:8765
}
```

With nginx, also disable buffering for server-sent events
(`proxy_buffering off;`), and pass the `Host` and `Origin` headers through
unchanged.

If browsers will call the gateway, list their origins in
`downstream.http.allowed_origins`.

### 3. Docker

```bash
docker build -t mcpshield .
docker run --rm -p 8765:8765 \
  -v "$PWD/mcpshield.yaml:/app/config/mcpshield.yaml:ro" \
  -v "$PWD/policies:/app/policies:ro" \
  -v mcpshield-data:/app/.mcpshield \
  -e GITHUB_TOKEN \
  mcpshield
```

**What the image provides:**

- it runs as an unprivileged user (uid 10001);
- the default command is `run --http`;
- a `HEALTHCHECK` calls `GET /healthz`, which returns `200 ok` without
  authentication.

**Settings needed in a container:**

- `downstream.http.host: 0.0.0.0`, so the published port is reachable;
- point `audit.db_path` and `state.db_path` at a volume, for example
  `/app/.mcpshield/…`, or they are lost when the container goes.

**Exposing the dashboard from a container:** set `dashboard.host:
0.0.0.0`, publish `8766`, and set a `dashboard.token`. With a non-loopback
bind, the loopback `Host` check no longer applies, so put the dashboard
behind TLS and keep it off public networks.

stdio upstreams that need Node (`npx`) or other tools must be installed in
the image. Extend it with your own `FROM mcpshield` layer.

**Running untrusted servers:** MCPShield is not a sandbox. A malicious
stdio server is a process with your user's rights. Run such servers in
their own container and connect to them over HTTP, or run the whole
gateway in a container with only the files it needs.

### 4. A public, read-only showcase

To show MCPShield to people (a portfolio, a talk), run a **separate**
dashboard on demo data, with `dashboard.public: true`. Visitors can look
at every page; only the token holder can act. Never point a public
dashboard at a real gateway's databases.

```yaml
# mcpshield.showcase.yaml
version: 1
upstreams: {}
audit: {db_path: .mcpshield-showcase/audit.db}
state: {db_path: .mcpshield-showcase/state.db}
dashboard:
  host: 127.0.0.1
  port: 8790
  token: ${MCPSHIELD_DASHBOARD_TOKEN}
  public: true
  public_url: https://mcpshield.example.com
```

Fill it by replaying the published attacks (no model, no API key, about
a minute), then serve it:

```bash
mcpshield bench wild --record .mcpshield-showcase
mcpshield dashboard -c mcpshield.showcase.yaml
```

Put it behind a TLS reverse proxy. The dashboard accepts the
`public_url` host and origin, so the proxy can pass them through:

```nginx
location / {
    proxy_pass http://127.0.0.1:8790;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_buffering off;              # the live feed is server-sent events
    proxy_read_timeout 1h;
}
```

The header counters cover 24 hours, so refresh the data on a schedule.
With systemd, a oneshot service running the `--record` command above
(`Nice=10`) and a timer with `OnCalendar=hourly` and `Persistent=true`
is enough. Each run adds about 90 audit records and cleans up its
temporary lab folders.

Before launch, check from outside: pages return 200 without the token,
any POST returns 401, and the responses carry the
Content-Security-Policy. Add `X-Robots-Tag: noindex` at the proxy while
it is still a preview.

## Authentication choices

| client | method | notes |
|---|---|---|
| Local, launched by you | stdio identity | No secret is needed: the OS user who launched it is trusted |
| Script, CI job, internal service | API key | `mcpshield keys new`. Store it in the client's secret store. Only the hash is in the config |
| Many users with an identity provider | OAuth 2.1 | The gateway validates JWTs (issuer, audience, expiry, scopes, signature via JWKS). Identity comes from `identity_claim` |

Upstream credentials are completely separate:

- they live only in the gateway's environment, referenced as `${VAR}`;
- they are attached to upstream requests by the gateway;
- client tokens are **never** passed through to upstreams.

## Files and data

| path (default) | contents | back up? |
|---|---|---|
| `mcpshield.yaml` | Config. Secrets should be `${VAR}` references, not values | yes (version control) |
| `policies/*.yaml` | Policy and its tests | yes (version control + CI) |
| `.mcpshield/audit.db` (+ `-wal`, `-shm`) | Hash-chained audit log | yes |
| `.mcpshield/state.db` | Approvals, tool pins, upstream health | yes (the pins are your approved tool definitions) |
| `.mcpshield/llm_cache.db` | Cached LLM verdicts | no (a cache) |
| `.mcpshield-showcase/` | Demo audit and state for a showcase dashboard (only if you run one) | no (regenerate with `bench wild --record`) |

Make sure `.mcpshield/` is not world-readable. Even redacted, audit
records show what your agents did.

To back up a live SQLite database, use `sqlite3 audit.db ".backup
backup.db"`, or `audit export` for the audit log. Don't copy the file
while it is being written.

## Audit log

### What is recorded

There is one record per decision. Record kinds:

- `request`: a client call;
- `tool_review`: a definition flagged, pinned or quarantined;
- `approval`: a human decision;
- `system`: startup, policy reloads, and similar.

| field | meaning |
|---|---|
| `seq`, `ts` | Order and time |
| `kind` | `request`, `tool_review`, `approval` or `system` |
| `identity`, `transport`, `conversation` | Who, over which transport, in which conversation |
| `method`, `upstream`, `target` | e.g. `tools/call`, `github`, `github__create_issue` |
| `request_id` | The JSON-RPC id |
| `outcome` | `allowed`, `blocked`, `redacted`, `wrapped`, `flagged`, `quarantined`, `approved`, `denied`, `error`, `started` (system) |
| `action`, `rule_id`, `reason`, `error_code` | Why |
| `findings` | JSON list of detector findings (evidence already masked) |
| `latency_ms` | Time spent in the gateway and upstream |
| `arguments`, `result` | Only with `audit.payloads: full`: redacted JSON, size-capped |
| `prev_hash`, `hash` | The chain |

### The chain

```
hash = SHA-256( canonical_json([prev_hash, [ts, kind, identity, …, result]]) )
```

The first record's `prev_hash` is 64 zeros. Changing any field of any
record, deleting a record, or re-ordering records breaks every hash after
it. `mcpshield audit verify` names the first bad record.

### Anchoring the head (detects truncation and rewrites)

Someone who can write the database could delete the newest records, or
recompute the whole chain. To detect that, regularly copy the current head
hash **somewhere they can't write**, then check against it later:

```bash
# e.g. hourly, from cron, posting to a ticket or another system's log
uv run mcpshield audit verify | tee -a /secure/anchors.log
# later
uv run mcpshield audit verify --expect-head <hash from the anchor>
```

### Durability trade-off

The audit log uses SQLite WAL with `synchronous=NORMAL`, which keeps the
per-call overhead low. A crash of the **process** loses nothing. A crash
of the **OS**, or a power loss, can lose the last few records. For
stricter durability, back the database with storage that has a battery-
backed write cache.

### Retention

The log grows without bound. To archive it:

1. Export it: `audit export -o audit-2026-12.jsonl`.
2. Verify the export, and anchor its last hash.
3. Then start a new database (move the old file aside while the gateway is
   stopped).

A new database starts a new chain. Keep the anchor of the old one.

## Logging

- **Logs go to stderr** (stdout carries MCP traffic in stdio mode), in the
  format `time LEVEL logger: message`.
- **For stdio clients, stderr ends up in the client's MCP log.** For
  example, Claude Code shows it with `claude --debug`, or under the MCP
  server's log file.
- **Logs never contain:**
  - credentials (secrets are masked types);
  - upstream URLs' query strings (httpx request logging is silenced);
  - payload contents.

  A test asserts this across logs and both databases.

## Monitoring

- **`GET /healthz`** on the HTTP front-end returns `200 ok`.
- **The dashboard's Upstreams tab** shows each connection's status,
  failures and last error.
- **The audit database can be queried directly**, read-only. For example,
  blocked calls per rule:

  ```sql
  SELECT rule_id, count(*) FROM audit
  WHERE outcome IN ('blocked','quarantined') AND ts > strftime('%s','now','-1 day')
  GROUP BY rule_id ORDER BY 2 DESC;
  ```

- **`/events/audit`** (dashboard, authenticated) streams new records as
  server-sent events, if you want to forward them to a SIEM.

## Tuning

| symptom | what to change |
|---|---|
| Legitimate calls hit `-31005` | Raise `rate`/`burst` for that scope, or add a narrower `match` with a higher limit before the general one |
| A slow upstream times out (`-31011`) | `upstreams.NAME.timeout_s` |
| A flaky upstream keeps failing fast (`-31010`) | It is circuit-broken; see `breaker_threshold` / `breaker_cooldown_s`, and fix the upstream |
| Large results rejected (`-31020`) | `limits.max_message_bytes` |
| Too many tools held for review | Keep `quarantine_new_tools: false`, and use `poisoning.quarantine_at: malicious` |
| Too many results wrapped | `injection.on_suspicious: flag` (records findings, delivers unchanged) |
| A false positive on one tool | Approve it (`tools approve`), and report the text so the rule can be fixed |

## Hardening checklist

- [ ] A policy file is set, with `default: deny`, and its tests run in CI.
- [ ] Every upstream secret is a `${VAR}` reference; the YAML contains no secrets.
- [ ] `inherit_env` lists only what each stdio server needs.
- [ ] Untrusted servers run in a container or VM, not as local processes.
- [ ] HTTP beyond loopback is behind TLS. `allowed_origins` is empty, or exact.
- [ ] Each HTTP client has its own API key (or uses OAuth); old keys are removed.
- [ ] The dashboard is on loopback (use an SSH tunnel), or behind TLS with a configured token.
- [ ] `dashboard.public` is off, except on a separate showcase dashboard with its own demo databases.
- [ ] `.mcpshield/` is private to the gateway's user, and backed up.
- [ ] The audit head hash is anchored off-host on a schedule.
- [ ] `require_approval` covers destructive tools: writes, deletes, payments, sends.
- [ ] `mcpshield scan` runs on new MCP server configs before installing them.

## Upgrading

1. Run `uv sync`, then `mcpshield config check` and `mcpshield policy test`.
2. Restart the gateway. Databases are migrated in place with
   `CREATE … IF NOT EXISTS`, so existing pins, approvals and audit chains
   carry over.
3. Then run `mcpshield audit verify`.

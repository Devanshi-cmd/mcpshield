# CLI reference

```
mcpshield [--version] COMMAND [ARGS]...
```

Install with `uv sync`, then run every command as `uv run mcpshield …`.

**Common conventions:**

- **`-c, --config PATH`** chooses the config file. The default is
  `./mcpshield.yaml`, or the `MCPSHIELD_CONFIG` environment variable.
- **stdout carries data** (or MCP traffic, for `run --stdio`). Messages
  for people go to **stderr**, so you can pipe output safely.
- **Exit codes:** `0` success; `1` failure or a check that failed; `2`
  missing prerequisite (e.g. `ANTHROPIC_API_KEY`).

| command | what it does |
|---|---|
| [`run`](#run) | Run the gateway (stdio and/or HTTP), with the dashboard |
| [`config check`](#config-check) | Validate the config and print a summary |
| [`keys new`](#keys-new) | Create an API key for an HTTP client |
| [`policy test`](#policy-test) | Run sample requests against a policy (policy-as-code) |
| [`approvals list / approve / deny`](#approvals) | Decide calls waiting on `require_approval` |
| [`tools list / approve / diff`](#tools) | Inspect tool pins, approve quarantined tools, see what changed |
| [`audit verify / export`](#audit) | Check the hash chain; export records |
| [`scan`](#scan) | Statically scan servers for poisoned tools and prompts |
| [`dashboard`](#dashboard) | Serve the dashboard on its own |
| [`demo`](#demo) | Attack lab: a real AI agent (Claude, OpenRouter or Venice), gateway OFF vs ON |
| [`bench detect / wild / latency`](#bench) | Detection quality, published attacks, latency |

---

## `run`

```
mcpshield run [-c PATH] [--stdio] [--http] [--log-level LEVEL]
```

Starts the gateway. With no flag it serves **stdio**. `--http` serves
Streamable HTTP on `downstream.http.host:port/path`. Both flags together
serve both. If `dashboard.enabled` is true, the dashboard starts too, and
its login URL is logged.

- Logs go to stderr. `--log-level` takes `DEBUG`, `INFO` (default),
  `WARNING` or `ERROR`.
- Warnings:
  - no `policy.file` → every call is denied;
  - `--http` with no API keys and no OAuth → every HTTP request is
    rejected.
- Errors (exit 1): invalid config, invalid policy at startup, port in
  use, or `downstream.stdio.enabled: false` with `--stdio`.

Connecting clients (absolute paths matter, because the client chooses the
working directory):

```bash
# Claude Code (project scope writes .mcp.json)
claude mcp add --scope project mcpshield -- \
  uv run --directory "$PWD" mcpshield run --stdio -c "$PWD/mcpshield.yaml"

# Codex
codex mcp add mcpshield -- uv run --directory "$PWD" mcpshield run --stdio -c "$PWD/mcpshield.yaml"

# Any JSON-config client (Claude Desktop, Cursor, …)
{"mcpServers": {"mcpshield": {"command": "uv",
  "args": ["run", "--directory", "/abs/path", "mcpshield", "run", "--stdio",
           "-c", "/abs/path/mcpshield.yaml"]}}}
```

## `config check`

```
mcpshield config check [-c PATH]
```

Validates the file and prints:

- a table of upstreams (transport, target, era, how many env vars and
  headers, namespace);
- the downstream settings, API key count, policy file, audit settings and
  LLM layer.

**Secret values are never printed**, only counts. Exits 1 with the list of
problems if the file is invalid.

## `keys new`

```
mcpshield keys new --identity NAME [--id KEY_ID]
```

Generates a 256-bit random API key:

- **the key** goes to stdout, shown once;
- **the config entry** to paste under `auth.api_keys` goes to stderr.

```yaml
  - id: ci-bot
    identity: ci-bot
    key_sha256: 9f2c…
```

The client sends `Authorization: Bearer <key>`. To revoke a key, delete
its entry. To rotate one, add a new entry, switch the client over, then
delete the old entry.

## `policy test`

```
mcpshield policy test REQUESTS.yaml [-c PATH] [-p POLICY] [-v]
```

Evaluates sample requests against a policy, and prints the deciding
rule, action and reason for each. The policy comes from `-p` if given,
otherwise from the config's `policy.file`. **Exits 1 if any `expect:`
fails**, so you can run it in CI. `-v` adds a trace explaining why earlier
rules didn't match.

The requests file is a list, or a mapping with `requests:`:

```yaml
requests:
  - name: path traversal out of the sandbox     # optional label
    identity: local                             # default: local
    tool: filesystem__read_text_file            # or prompt: / resource: (exactly one)
    arguments: {path: /home/me/sandbox/../../etc/passwd}
    at: "2026-12-02T23:30:00+00:00"             # optional, for time windows (needs a timezone)
    expect: deny                                # allow | deny | require_approval | redact
  - name: read a resource
    resource: "file:///etc/hosts"
    upstream: filesystem                        # resources need an explicit upstream
    expect: deny
```

The shipped `policies/tests/default.yaml` is a good template.
`.github/workflows/ci.yml` runs it on every push.

## `approvals`

```
mcpshield approvals list    [-c PATH] [--all]
mcpshield approvals approve ID [-c PATH] [--note TEXT]
mcpshield approvals deny    ID [-c PATH] [--note TEXT]
```

- **`list`** shows pending requests (`--all` includes decided ones):
  id, status, age, identity, target, rule and arguments.
- **`approve`** lets a waiting call through. If the request is a tool
  review or a tool change, approving it also **pins the tool's current
  definition**.
- **`deny`** refuses the call. The client gets `-31002` ("a human denied
  this call"), with `--note` appended to the reason.

Decisions are recorded with who made them: `cli:<your OS user>` here, and
`dashboard` for clicks in the dashboard. Approving an id that is no longer
pending exits 1.

How quickly the waiting call resumes depends on where the decision was
made:

- **dashboard:** immediately;
- **CLI:** within the gateway's polling interval of the shared state
  database (a quarter of a second).

## `tools`

```
mcpshield tools list    [-c PATH]
mcpshield tools approve NAMESPACED_TOOL [-c PATH] [--kind tools|prompts]
mcpshield tools diff    NAMESPACED_TOOL [-c PATH] [--kind tools|prompts]
```

- **`list`**: every tool and prompt the gateway has seen. Shows approved
  or quarantined status, the pinned hash (`→ pending hash` when it
  changed), the first-seen time and the quarantine reason.
- **`diff`**: a unified diff between the pinned (approved) and the
  current definition. For a tool quarantined on first sight, it prints
  the full definition instead.
- **`approve`**: pins the current definition and resolves the matching
  approval request. Clients get `notifications/tools/list_changed`, and
  the tool reappears.

Always use the namespaced name: `weather__get_weather`.

## `audit`

```
mcpshield audit verify [-c PATH] [--expect-head HASH]
mcpshield audit export --out FILE|- [-c PATH]
```

- **`verify`** recomputes the hash chain from the first record:
  - **intact:** prints `audit log intact: N records, head <hash>` and
    exits 0;
  - **tampered:** prints the first bad record and what is wrong (edited
    record, broken link, deleted rows) and exits 1;
  - **`--expect-head HASH`** also requires a previously anchored head
    hash to still be in the log, which detects **truncation**. Anchor the
    head regularly outside the gateway host: a ticket, a chat message,
    another system's log.
- **`export`** writes every record as JSON Lines, including `prev_hash`
  and `hash`, so the chain can be re-verified elsewhere. `-o -` writes to
  stdout.

## `scan`

```
mcpshield scan CONFIG [--json]
```

Connects to each server (no client traffic is proxied), lists every tool
and prompt, and runs the poisoning and shadowing detectors over them.
`CONFIG` can be either of:

- an `mcpshield.yaml`;
- **any MCP client's config** with an `mcpServers` mapping: `.mcp.json`,
  `claude_desktop_config.json`, `~/.cursor/mcp.json`. Relative commands
  resolve against that file's directory.

It prints a table of items with verdict, score, top rule and the first
evidence (with where it was found, e.g. *via unicode-tags*). Servers that
fail to start are listed as warnings. **Exits 1 if anything is
malicious**, which suits a pre-install check in CI. `--json` prints
machine-readable output.

## `dashboard`

```
mcpshield dashboard [-c PATH] [--port N]
```

Serves the dashboard without the gateway. It reads the same audit and
state databases, so you can watch a gateway that runs elsewhere on the
same host, or use it for review. Approvals work as well. See
[DASHBOARD.md](DASHBOARD.md).

## `demo`

```
mcpshield demo [-c PATH] [--only ID]... [--mode off|on|both]
               [--provider anthropic|openrouter|venice] [--model MODEL] [-v]
```

Runs the attack lab (see `attacks/README.md`):

- **The agent:** a real model. By default Claude Haiku 5.5
  (`ANTHROPIC_API_KEY`). With `--provider openrouter` it is any OpenRouter
  model with tool calling (`OPENROUTER_API_KEY`, default model
  `mistralai/ministral-8b-2512`). With `--provider venice` it is a Venice
model (`VENICE_API_KEY`, default `venice-uncensored-1-2`, an uncensored
model with tool calling; the account needs credit). The key's variable is required (exit 2
  without it).
- **What it attacks:** seven harmless "malicious" servers.
- **The runs:** each attack runs with the gateway OFF, then ON.

The output is a before/after table: *attack succeeded* (with what leaked),
*blocked*, or *not exploited* (the model didn't follow the attack). Usage
and cost are printed at the end (OpenRouter reports the billed cost); a
full run costs a few cents at most.

**Why OpenRouter:** a safety-trained model often refuses these attacks on
its own, so the OFF column shows "not exploited". A less guarded or
uncensored model follows them, which shows the point of the gateway: even
an agent that *does* try to leak your secrets can't. Recommended:
`--provider openrouter` (ministral-8b). See the
[measured results](../attacks/README.md#measured-results-2026-12-02).

- **`-c`:** only the config's audit database is used, so the dashboard's
  **Live** mode animates the demo.
- **`--only`:** repeat it to pick scenarios.
- **`-v`:** shows the agent's transcript.

Exits 1 if any attack succeeded with the gateway ON.

## `bench`

```
mcpshield bench detect  [--llm] [--model MODEL] [--misses]
mcpshield bench wild    [--case ID]... [--llm PROVIDER:MODEL]... [--write]
mcpshield bench latency [--calls N] [--duration S] [--json]
```

- **`detect`**: precision, recall and F1 per detector, on the labelled
  datasets in `bench/data/`. Results are split into dev (used for tuning),
  held-out test, and all.
  - `--llm` adds a rules + Claude Haiku 5.5 column and prints the LLM
    cost. Cached results are free.
  - `--misses` lists the missed and false-alarm item ids.
- **`wild`**: replays published, in-the-wild MCP attacks (the corpus in
  `bench/wild/cases/`, one YAML file per attack with its source) with the
  gateway off and on. The attack must succeed off; on, it counts as stopped
  if the stolen data never reached the attacker. The default agent is a
  scripted worst case that obeys every injected instruction that reaches
  it, so no model or API key is needed.
  - `--llm provider:model` also replays every case with a real model
    (`anthropic:claude-haiku-5-5`, `openrouter:<model>`, `venice:<model>`).
    Repeatable. Costs a few cents per model.
  - `--write` saves the results to `mcpshield/dashboard/data/wild_results.json`,
    which the dashboard's public **Tested against** page (`/tested`) shows.
  - See [bench/wild/README.md](../bench/wild/README.md) for the case format.
- **`latency`**: `tools/call` p50/p95/p99 for three paths: direct, through
  the gateway with detectors off, and with everything on. Also throughput
  for concurrent sessions.

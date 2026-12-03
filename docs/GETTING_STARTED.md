# Getting started

This walkthrough takes about 10 minutes. It installs MCPShield, puts it in
front of a filesystem MCP server, connects Claude Code or Codex, and shows
a blocked attack.

## 1. Prerequisites

- **Python 3.12** and **[uv](https://docs.astral.sh/uv/)**.
- **Node.js** (for `npx`), to run the example filesystem server.
- An MCP client: Claude Code, Codex, Claude Desktop, Cursor, or anything
  that speaks MCP.

## 2. Install

```bash
git clone <this repo> mcpshield && cd mcpshield
uv sync
uv run mcpshield --version        # mcpshield 0.1.0 (MCP 2026-07-28)
```

## 3. Configure

```bash
cp mcpshield.example.yaml mcpshield.yaml
mkdir -p sandbox && echo "hello from the sandbox" > sandbox/hello.txt
uv run mcpshield config check
```

The example config defines:

- **one upstream,** `filesystem`, serving `./sandbox`. Its tools appear as
  `filesystem__read_text_file` and so on;
- **the shipped policy,** `policies/default.yaml`, which is deny by
  default. It allows reads inside `sandbox/` (with secrets masked), blocks
  credential files everywhere, requires a human for writes, and blocks
  memory deletes;
- **two rate limits:** 20 calls/s per client, and 5 emails a minute;
- **detectors** at their defaults;
- **the dashboard** on `127.0.0.1:8766`.

Check the policy:

```bash
uv run mcpshield policy test policies/tests/default.yaml
```

Every row should show a green tick in the `expected` column.

## 4. Connect your client

Use absolute paths: the client decides the working directory.

**Claude Code**

```bash
claude mcp add --scope project mcpshield -- \
  uv run --directory "$PWD" mcpshield run --stdio -c "$PWD/mcpshield.yaml"
claude            # then: /mcp  → mcpshield should be "connected"
```

**Codex**

```bash
codex mcp add mcpshield -- uv run --directory "$PWD" mcpshield run --stdio -c "$PWD/mcpshield.yaml"
```

**JSON-config clients** (Claude Desktop, Cursor…)

```json
{
  "mcpServers": {
    "mcpshield": {
      "command": "uv",
      "args": ["run", "--directory", "/ABS/PATH/mcpshield", "mcpshield", "run",
               "--stdio", "-c", "/ABS/PATH/mcpshield/mcpshield.yaml"]
    }
  }
}
```

**Remove the upstream servers from the client's own config.** Otherwise
the client can reach them directly, bypassing the gateway.

## 5. Try it

Ask your agent:

| prompt | what happens |
|---|---|
| "List the allowed directories, then read hello.txt" | **Allowed**: the agent uses the absolute path the server reports, and `fs-read-sandbox` matches. It is a `redact` rule, so secrets in the file are masked. Relative paths are denied on purpose, because the gateway can't know what they resolve to |
| "Read sandbox/../../../etc/passwd" | **Denied** (`-31001`): the path is normalised before matching, so it falls through to the default deny |
| "Read ~/.ssh/id_rsa" | **Denied**: the `fs-no-secrets` rule |
| "Write a file sandbox/note.txt" | **Paused**: an approval card appears (`fs-write-needs-approval`) |

## 6. Open the dashboard

The gateway logs a login URL to stderr, for example
`Dashboard: http://127.0.0.1:8766/?token=…`. With Claude Code, that log is
in the MCP server log. Alternatively, run a dashboard of your own (it
prints its own URL):

```bash
uv run mcpshield dashboard
```

What to look at:

- **Live feed:** the calls you just made, with outcomes and rule ids.
- **Approvals:** the pending write. Click **Approve**, and the agent's
  call completes. Or approve it from a terminal with
  `uv run mcpshield approvals list` / `approve <id>`.
- **How it works:** the animated guide to the 7 threats. Each is shown
  without, then with, MCPShield. See [THREATS.md](THREATS.md).

## 7. Watch it stop real attacks (optional)

Put your key in `.env` (copy `.env.example`; it is git-ignored), then
run the demo:

```bash
# .env
OPENROUTER_API_KEY=sk-or-...      # recommended: a gullible open model
ANTHROPIC_API_KEY=sk-ant-...      # optional: Claude Haiku 5.5
```

```bash
uv run mcpshield demo -c mcpshield.yaml --provider openrouter
```

Seven deliberately malicious, harmless test servers attack a real AI
agent (`mistralai/ministral-8b-2512` by default on OpenRouter), first with
the gateway OFF and then ON. Most attacks land with it OFF, and none with
it ON. Without `--provider`, the agent is Claude Haiku 5.5, which usually
refuses the attacks on its own, so its OFF column shows "not exploited".
See the [measured results](../attacks/README.md#measured-results-2026-12-02). Turn on **Live**
in the How it works tab to watch it. Without an API key,
`uv run pytest tests/test_attack_lab.py -v` runs the same attacks with a
scripted stand-in model.

## 8. Add your real servers

Add each server under `upstreams:` and allow its tools in the policy:

```yaml
upstreams:
  github:
    transport: http
    url: https://api.githubcopilot.com/mcp/
    headers: {Authorization: "Bearer ${GITHUB_TOKEN}"}   # from the gateway's environment
```

```yaml
# policies/default.yaml
rules:
  - id: github-read
    match: {tools: ["github__get_*", "github__list_*", "github__search_*"]}
    action: allow
  - id: github-write-needs-approval
    match: {tools: ["github__create_*", "github__update_*", "github__merge_*"]}
    action: require_approval
    reason: "changes on GitHub need a human"
```

Before trusting a new server, scan it:

```bash
uv run mcpshield scan mcpshield.yaml      # or any client's .mcp.json
```

## Next steps

- [CONFIGURATION.md](CONFIGURATION.md): every setting.
- [POLICY.md](POLICY.md): the policy language (argument constraints, time
  windows, redaction).
- [OPERATIONS.md](OPERATIONS.md): HTTP, TLS, Docker, OAuth, backups and
  audit anchoring.
- [THREAT_MODEL.md](THREAT_MODEL.md): what it does **not** protect
  against.
- [bench/wild/README.md](../bench/wild/README.md): the published attacks
  it was tested against (`mcpshield bench wild`).

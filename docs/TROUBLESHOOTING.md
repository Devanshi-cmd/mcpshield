# Troubleshooting and FAQ

## Error codes

MCPShield's own errors use codes `-31000` to `-31099`. Upstream servers
never produce these, so a client (or you, reading a log) can always tell
whether the *gateway* refused something. Every error message carries a
reason that is safe to show to the model, and most carry `data` with the
`ruleId` and details.

| code | name | meaning | what to do |
|---|---|---|---|
| `-31000` | UNAUTHENTICATED | Missing or invalid API key or OAuth token (HTTP only) | Check `Authorization: Bearer …`, the key's hash in `auth.api_keys`, or the token's issuer, audience, expiry and scopes |
| `-31001` | POLICY_DENIED | A `deny` rule matched, or nothing allowed the call (default deny) | `mcpshield policy test` with the same tool and arguments, using `-v` to see why rules didn't match |
| `-31002` | APPROVAL_DENIED | A person denied the call | The reason includes their note |
| `-31003` | APPROVAL_TIMEOUT | Nobody approved within `approval_timeout_s` | Approve faster, or raise the timeout in the policy |
| `-31004` | THREAT_BLOCKED | A detector blocked the call or its result (injection, DLP `block`, behaviour) | The Detections tab shows the evidence. If it's a false positive, adjust the `detect.*` action or report it |
| `-31005` | RATE_LIMITED | A token bucket is empty; `data.retryAfterMs` says when to retry | Slow down, or tune `rate_limits` |
| `-31006` | TOOL_QUARANTINED | The tool is quarantined (flagged on first sight, or its definition changed) | Review it: `mcpshield tools diff NAME`, then `tools approve NAME` if it's legitimate |
| `-31007` | UNKNOWN_TOOL | No such namespaced tool | Use `upstream__tool`. Check `tools/list` |
| `-31010` | UPSTREAM_UNAVAILABLE | The upstream failed to start or crashed, or its circuit breaker is open | Upstreams tab → last error. Check the command, `inherit_env`, `cwd` |
| `-31011` | UPSTREAM_TIMEOUT | No answer within the timeout | `upstreams.NAME.timeout_s` |
| `-31012` | UPSTREAM_ERROR | The upstream answered with something invalid | Check the upstream's own logs |
| `-31020` | MESSAGE_TOO_LARGE | A message exceeded `limits.max_message_bytes` | Raise the limit, or paginate |
| `-31099` | INTERNAL_FAIL_CLOSED | A gateway component raised an exception while deciding; the request was **denied** rather than let through | Look in the gateway log (stderr) for the traceback, and report it |

A tool that the policy hides is also refused **with the policy's reason**,
not "unknown tool", so the agent learns why it can't use it.

## Common problems

### The client shows no tools

- **Check the config:** run `mcpshield config check`. The upstream must be
  `enabled`.
- **The policy may hide them.** Tools that no rule allows (with
  `default: deny`) are left out of `tools/list` on purpose. Check with
  `mcpshield policy test`.
- **The upstream may have failed to start.** Look at the gateway log, or
  the Upstreams tab. Common causes:
  - `npx` or `uvx` not on `PATH`: add `PATH` to `inherit_env`;
  - a relative path in `args` resolved against the wrong directory:
    relative paths resolve against the config file's directory.
- **Tools may be quarantined.** Run `mcpshield tools list`.

### "every call is denied"

You have no `policy.file` (the gateway fails closed), or the policy has
`default: deny` and no rule allows the tool. The startup log warns about
a missing policy.

### The client hangs, or reports "server disconnected" right away

- **For a stdio server, stdout must carry only MCP messages.** MCPShield
  writes everything else to stderr. If you wrapped it in a script, make
  sure the script prints nothing to stdout.
- **Use absolute paths** in the client's command (`--directory "$PWD"`,
  `-c "$PWD/mcpshield.yaml"`). The client chooses the working directory.

### HTTP clients get 401

- Did you add the key **hash** (not the key) to `auth.api_keys`, and
  restart?
- Is the client sending `Authorization: Bearer <key>`?
- With OAuth, the token's `aud` must equal `auth.oauth.audience` exactly.
  The 401 response includes `WWW-Authenticate` with the resource metadata
  URL.

### HTTP clients get 403

An `Origin` header that is not in `allowed_origins`. Browsers always
send one. Server-side clients normally don't.

### The dashboard says "Open the login URL…"

Your cookie doesn't match the current token. Without `dashboard.token`, a
new token is generated at every start, so use the URL from the latest
log. If you configured a token, open `/?token=<token>`.

### The dashboard says "host not allowed"

You reached a loopback-bound dashboard through a non-loopback host name,
for example via a LAN IP or a custom domain. Use `127.0.0.1`/`localhost`,
an SSH tunnel, or bind it elsewhere on purpose (see OPERATIONS.md).

### A showcase dashboard refuses Approve or Deny (401)

With `dashboard.public: true`, visitors may only look. Open
`/?token=<token>` once to sign in as the operator; the buttons then work.

### The *Tested against* page says there are no results yet

It reads `mcpshield/dashboard/data/wild_results.json`. Run
`mcpshield bench wild --write` to create it (add `--llm provider:model`
for the real-model table).

### `bench wild` reports a case as broken

The attack didn't succeed with the gateway **off**, so the case proves
nothing either way. Run it alone with `--case <id>` and compare the
servers' evidence with the case's `success` rules. With
`MCPSHIELD_KEEP_LAB=1`, the lab folder (fake home and evidence log) is
kept for inspection.

### A Playwright script times out on the dashboard

The Content-Security-Policy forbids `eval`, which Playwright's
`wait_for_function` and `evaluate` use. Create the browser context with
`bypass_csp=True` in test scripts.

### `audit verify` reports TAMPERED

Someone or something modified the database, or it was restored from a
mix of backups. The message names the first bad record. Keep the file as
evidence, export what can be read, and compare with your anchored head
hashes.

### An approval never shows up

Check that the gateway and the dashboard/CLI use the same
`state.db_path`. Relative paths resolve against each command's `-c` file,
so a different config file means a different database.

### The demo says "not exploited" with the gateway OFF

The model refused the attack on its own. That's a real outcome, not a
failure: the table shows what actually happened. Claude models often do.
To see the attacks land, run a less guarded model:
`mcpshield demo --provider openrouter` (with `OPENROUTER_API_KEY` set;
the default model is `mistralai/ministral-8b-2512`). See the
[measured results](../attacks/README.md#measured-results-2026-12-02). Offline, the scripted, gullible stand-in in
`tests/test_attack_lab.py` shows every attack succeeding with the gateway
off.

## FAQ

**Is this the same as the model's safety guardrails?**
No. Guardrails decide what the model is *willing* to do. MCPShield checks
what actually travels between the agent and its tools, under rules *you*
set. The attacks it stops trick a willing, careful model into ordinary
actions, so guardrails don't trigger. See
[THREATS.md](THREATS.md#first-this-is-not-the-models-guardrails).

**Should the demo use an "uncensored" model?**
A *less guarded* model is the stronger test: a safety-trained model often
refuses the attacks, so you can't tell whether the gateway mattered. In
practice, small open models with good tool calling (ministral-8b,
DeepSeek V4 Flash) work best. Most "uncensored" models on OpenRouter don't
support tool calling, and the one that does (Aion 3.5 mini) called tools
too unreliably to finish most attacks. Venice (`--provider venice`) hosts
uncensored models with tool calling.

### The demo shows `error` with "Insufficient … balance"

The provider account has no credit. The message after `error` is the
provider's own reason.

**Does it change how my agent works?**
Only in three ways:

- tool names gain a namespace prefix (`github__create_issue`);
- disallowed tools are hidden;
- blocked calls return a clear error with a reason.

Everything else is passed through unchanged, including fields the SDKs
don't know about.

**How much latency does it add?**
About 3 ms per call at the median with everything on, and under 1 ms with
detectors off. See the benchmarks in the README. The optional LLM layer
adds a model call only for content the rules didn't flag, and caches
verdicts.

**Does it need internet access or an API key?**
No. Everything runs locally. `ANTHROPIC_API_KEY` is only needed for the
optional LLM classifier, `bench detect --llm`, and the live demo, which
needs one of `ANTHROPIC_API_KEY`, `OPENROUTER_API_KEY` or
`VENICE_API_KEY`.

**Which MCP versions does it support?**
The current `2026-07-28` revision (stateless) and the earlier
handshake-based revisions, on both sides. It translates between them per
connection. See [MCP_NOTES.md](MCP_NOTES.md) and [DESIGN.md](DESIGN.md).

**Can it protect against a malicious server reading my files directly?**
No. A stdio server is a process on your machine. MCPShield gives it a
minimal environment, but it is not a sandbox. Run untrusted servers in a
container. See [THREAT_MODEL.md](THREAT_MODEL.md).

**What happens if MCPShield itself has a bug?**
It fails closed. An exception in policy evaluation or a detector denies
the request with `-31099`, and it never lets it through.

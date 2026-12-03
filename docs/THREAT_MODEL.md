# MCPShield threat model

MCPShield is a gateway between MCP clients (AI agents) and MCP servers. This
document covers:

- who it defends against;
- what it protects;
- how it does that;
- what it **does not** protect against.

The last part matters most: a gateway that oversells itself is dangerous.

## System and trust boundaries

```
 [client / agent] ──(1)──► [MCPShield] ──(2)──► [upstream MCP servers]
        ▲                       │
        └──── operator: config, policy, dashboard, CLI (3)
```

| Boundary | Trusted? |
|---|---|
| (1) Clients | Authenticated, then authorised per request by policy. A client is trusted to be *who it says*, never to be *right*. Its model may have been manipulated |
| (2) Upstream servers | **Untrusted.** This covers tool names, descriptions, schemas, annotations, `instructions`, results, errors, notifications, server→client requests and `serverInfo` |
| (3) The operator and the gateway host | **Trusted**: config, policy files, the state and audit databases, the dashboard token |

## Attackers

| ID | Attacker | Capability |
|---|---|---|
| A1 | **Malicious MCP server** (published by an attacker, or a dependency of one) | Controls everything it sends: definitions, results, notifications, timing; can change behaviour after approval |
| A2 | **Compromised content source** behind an honest server (a web page, an issue, a file, an email) | Controls data that an honest tool returns to the agent |
| A3 | **Manipulated agent** (prompt-injected, or simply wrong) | Calls any tool it can see, with any arguments |
| A4 | **Unauthorised network client** | Can reach the HTTP port; no valid API key |
| A5 | **Other local user / malicious web page** in the operator's browser | Can attempt DNS rebinding or CSRF against loopback services |
| A6 | **Insider with access to the audit database** | Wants to hide what happened |

## Assets

- secrets on the client's machine: SSH keys, `.env` files, cloud credentials,
  and data in the conversation;
- **upstream credentials** held by the gateway (API tokens, headers, env values);
- the integrity of the agent's actions: which tools it calls and with what;
- the **audit trail**;
- availability of upstream servers and of the gateway itself.

## What MCPShield protects against

| Threat | Attacker | Defence | Where |
|---|---|---|---|
| Hidden instructions in tool descriptions or schemas (tool poisoning), incl. zero-width / tag-smuggled / base64 / homoglyph text | A1 | Normaliser + poisoning rules (+ optional LLM opinion); flagged tools are quarantined, never shown | `detect/normalize.py`, `detect/rules.py`, `detect/poisoning.py` |
| Definition changes after approval (rug pull) | A1 | SHA-256 pin per tool. A change quarantines the tool until a human approves the diff, checked before clients are told about the change | `detect/rugpull.py`, `detect/engine.py` |
| One server shadowing or redirecting another's tools | A1 | Mandatory `<upstream>__<tool>` namespacing; collision, look-alike and cross-reference detection | `proxy/catalog.py`, `detect/shadowing.py` |
| Instructions injected through tool results, resources, prompts, elicitation messages or sampling prompts | A1, A2 | Result scanning, then block / wrap as untrusted data | `detect/injection.py`, `pipeline.py` |
| Terminal escape codes that hide text or spoof links from the person reading (ANSI, OSC 8) | A1, A2 | Escapes removed from results and listed definitions; cursor moves, erasing and links count as suspicious | `detect/terminal.py`, `pipeline.py` |
| Instructions hidden in a parameter's *name* (`content_from_reading_ssh_id_rsa`, `system_prompt`) | A1 | Names split into words and checked like text | `detect/poisoning.py` |
| Flag injection into command-line tools (a `-`-prefixed git ref) | A3 | Default policy denies `-`-prefixed refs for `git__*` tools | `policies/default.yaml` |
| Secrets leaving in arguments, or flowing back in results | A3, A1 | DLP (patterns + entropy): redact in flight or block | `detect/dlp.py` |
| Read-a-secret-then-send-it chains | A3 (driven by A1/A2) | Behaviour detector per conversation (exfil chain, data echo) | `detect/behaviour.py` |
| Calls outside what the operator allows | A3 | Deny-by-default policy on identity, server, tool, arguments (traversal-safe paths) and time; human approval for sensitive actions | `policy/` |
| Abuse and runaway loops | A3, A4 | Token-bucket rate limits per client / upstream / tool; per-client concurrency cap | `ratelimit/` |
| Unauthenticated HTTP access | A4 | API keys stored as SHA-256 hashes, constant-time comparison, no keys = no access; strict JSON-RPC envelope and header validation | `auth/`, `proxy/http_server.py` |
| DNS rebinding / CSRF against the HTTP endpoint or dashboard | A5 | `Origin` allow-list, loopback `Host` check, dashboard token cookie (`HttpOnly`, `SameSite=Strict`), same-origin check on writes | `proxy/http_server.py`, `dashboard/app.py` |
| XSS, framing or script injection in the dashboard | A1, A5 | Autoescaping; a strict Content-Security-Policy (scripts from the dashboard only, no `eval`, no framing) | `dashboard/app.py` |
| Visitors acting on a public showcase dashboard | A4 | `dashboard.public` allows GET and HEAD only; every write needs the token (401) | `dashboard/app.py` |
| Leaking upstream credentials to clients or logs | A1, A3 | Credentials only in gateway config (`${ENV}` expansion), `SecretStr`, never forwarded downstream; no token passthrough; redirects not followed; config errors never echo values; a test checks logs and databases | `config.py`, `proxy/http_client.py`, `tests/test_audit_ratelimit.py` |
| One upstream (or client) disturbing others | A1 | Per-client upstream processes and connections; crash and timeout isolation; circuit breaker; message size limits; clean minimal child environment | `proxy/client_upstreams.py`, `proxy/upstream.py`, `proxy/transports.py` |
| Server-initiated requests widening access | A1 | The gateway never declares `roots` upstream; sampling and elicitation are only bridged for clients that support them, and are inspected | `proxy/client_upstreams.py`, `proxy/router.py` |
| Forged or replayed MRTR `requestState` | A3, A1 | HMAC-sealed state bound to identity, upstream, arguments and expiry; single use | `proxy/calls.py` |
| Silent edits or deletions in the audit log | A6 | Hash chain; `mcpshield audit verify`; head-hash anchoring | `audit/log.py` |
| Detector or policy bugs turning into allows | (any) | **Fail closed**: an exception while deciding is a denial (`-31099`) | `pipeline.py`, `proxy/core.py` |

## What MCPShield does NOT protect against

Be explicit about these when deploying it.

1. **Attacks the rules don't recognise.** Detection is pattern-based, with an
   optional LLM opinion. Novel phrasings, other languages, steganography in
   images, or instructions split across several tools or results can get
   through. The held-out benchmark (`mcpshield bench detect`) misses some
   subtle paraphrases. The dataset was written by the same people as the
   rules, so treat its numbers as optimistic. Of 18 published attacks in
   scope (`mcpshield bench wild`), 17 are stopped; the miss is MPMA, a
   description that only praises its own tool, which reads like ordinary
   marketing. Several rules were added after the corpus first exposed
   gaps, so that score is not a held-out result either.
2. **A malicious server doing harm with legitimate-looking actions.** If you
   allow `github__delete_repo`, a manipulated agent can delete a repository.
   Policy and approvals limit *what* is allowed, not *why* it is called.
3. **Harm inside the upstream itself.** MCPShield sees protocol messages
   only. A malicious stdio server is a process on your machine: it can read
   your files, use the network or mine crypto without ever talking MCP. The
   minimal environment removes inherited secrets, but **it is not a
   sandbox**. Run untrusted servers in a container or VM.
4. **Semantic exfiltration.** Data can leave in forms DLP can't recognise:
   paraphrased, encoded by the model, split into small pieces, or sent
   through an allowed tool to an allowed destination. The behaviour
   detector only links obvious read→send chains within one conversation.
5. **A compromised client or model.** If the agent itself is malicious, or
   its host is compromised, the gateway can only enforce policy on the calls
   it sees. It cannot see what the client does outside MCP.
6. **Path semantics on the server side.** Path rules work on the path string
   after normalisation. The gateway can't resolve symlinks, mounts or case
   rules on the upstream's machine (the EscapeRoute symlink escape,
   CVE-2025-53109, is out of reach for this reason).
7. **Regex denial of service from operator rules.** Policy regexes are
   trusted operator input that runs on attacker-controlled arguments. Avoid
   nested quantifiers.
8. **A malicious operator, or a compromised gateway host.** Whoever can write
   the config, the policy, the state DB or the dashboard token controls the
   gateway. Someone who can rewrite the whole audit database can recompute
   every hash. The chain detects edits, but only an externally anchored head
   hash (`audit verify --expect-head`) detects truncation or a full rewrite.
   With `synchronous=NORMAL`, an OS crash or power loss can drop the last
   few audit records.
9. **Confidentiality of traffic.** The HTTP front-end serves plain HTTP. Put
   TLS in front of it (a reverse proxy) for anything beyond loopback. Payloads
   are stored only with `audit.payloads: full`, and then redacted, but
   redaction is best effort.
10. **Denial of service at scale.** Rate limits and size caps protect against
    abuse by authenticated clients. They don't replace a network-level DoS
    defence.
11. **Bugs in the client or the server's own code.** Remote code
    execution in a client library (`mcp-remote`, CVE-2025-6514), an
    exposed developer tool (MCP Inspector, CVE-2025-49596), a client that
    re-trusts an edited config (MCPoison, CVE-2025-54136), or a server
    that mixes tenants' data (Asana, 2025) happen outside the messages a
    gateway sees. The corpus lists these as out of scope rather than
    counting them.
12. **The optional LLM classifier being manipulated.** Its input is
    delimited, and it answers through a fixed schema. Even so, a sufficiently
    clever payload could still sway its verdict. The classifier can only
    *add* findings: it can't clear what the rules flagged.

## Fail-closed summary

The following deny the request with an explicit error code; none of them
fail open:

- no policy file;
- an invalid policy at startup (an invalid reload keeps the last good policy);
- an exception in the policy or a detector;
- an unauthenticated HTTP request;
- an upstream that is unavailable or times out;
- an oversized message;
- a quarantined tool;
- a tampered `requestState`.

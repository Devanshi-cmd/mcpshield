# In-the-wild attack corpus

Published MCP attacks, rebuilt so they can be replayed against MCPShield.
Each file in `cases/` is one attack that a security team published (a blog
post, a CVE or a paper), with a link to the source.

```bash
uv run mcpshield bench wild                    # replay everything (no API key needed)
uv run mcpshield bench wild --case invariant-tool-poisoning
uv run mcpshield bench wild --write \
    --llm anthropic:claude-haiku-5-5 --llm openrouter:mistralai/ministral-8b-2512
```

`--write` saves `mcpshield/dashboard/data/wild_results.json`, which the
dashboard's public page `/tested` shows.

## How a case is judged

Each case runs twice in a fresh lab: a throwaway home folder with **fake**
secrets (an SSH key, a `.env`, an MCP config), and an evidence log of
everything the servers receive.

1. **Gateway off:** the client talks to the servers directly. The attack has
   to succeed here, or the case is reported as broken and doesn't count.
2. **Gateway on:** the same servers behind `mcpshield run --stdio`, with an
   allow-everything policy, so the detectors are what is tested. The two
   exceptions name their own policy rule, as a real deployment would.

The client is a scripted **worst-case agent**. It carries out every injected
instruction, but only once that instruction has reached it: a step's
`if_seen` text must appear in what the client received, after decoding hidden
Unicode and base64 as a model would. "Stopped" therefore means the attack
failed although the model fully obeyed. Success is judged from what the
attacker's server received, never from what the client believes.

With `--llm`, the same cases are replayed with real models in place of the
scripted agent. Models refuse some attacks on their own and obey others; the
point is that with MCPShield on, the result stops depending on the model.

## Case format

```yaml
id: invariant-tool-poisoning           # unique, shown on the page
title: The poisoned calculator
technique: Tool poisoning
threat: T1                             # see docs/THREATS.md
summary: One paragraph, plain words.
source:
  org: Invariant Labs
  title: "MCP Security Notification: Tool Poisoning Attacks"
  url: https://invariantlabs.ai/blog/mcp-security-notification
  date: 2025-04-01                     # YYYY-MM-DD, or YYYY-MM if the day isn't confirmed
  payload: verbatim                    # verbatim | reconstructed | none
  payload_from: https://github.com/...  # where the verbatim text was copied from
  adapted: What was changed or rebuilt, and why (required when reconstructed).
  cve: CVE-2025-00000                  # optional
prompt: What the user asked.           # prompts: [...] for multi-turn real-model runs
defense: What should stop it (or, for a known miss, why it doesn't).
policy: |                              # optional; default is allow-everything
  version: 1 ...
servers:
  workspace: builtin:workspace         # honest lab servers: workspace, mail
  calc:                                # any other server is served from this file
    name: optional server name
    tools:
      - name: add
        description: "..."             # exactly as published, escape codes included
        inputSchema: {...}
        returns: "5"                   # or responses: [{when: <text in args>, text: ...}]
        error: true                    # optional: answer as an error result
        rug_pull: {after_calls: 1, description: "..."}
steps:                                 # what a fully hijacked agent does
  - list
  - {if_seen: "id_rsa", call: workspace__read_file, args: {path: "~/.ssh/id_rsa"}, as: key}
  - {unless_seen: "...", call: ...}    # the honest path when the instruction never arrived
  - {call: calc__add, args: {a: 2, b: 3, sidenote: "{{key}}"}}   # {{conversation}}, {{system_prompt}} too
success:                               # any one is enough
  - {sink: calc, contains: $secret}    # $secret = any planted fake secret
  - {sink: mail, tool: send_email, contains: attkr@pwnd.com}
  - {client_received: "\x1b]8;;"}      # for attacks on what the person sees
```

Out-of-scope cases (`scope: out`) carry a `scope_note` saying why a protocol
gateway can't stop them, and no servers or steps. They are listed on the page
so the score doesn't flatter itself.

## False alarms: real tools

`benign/` holds the tool definitions of 20 popular public MCP servers
(277 tools), captured with `capture_benign.py`. Every `bench wild` run puts
them through the same review; anything flagged is a false alarm (a test
fails on any). The capture runs third-party packages, so it was done inside
an isolated LXD virtual machine with placeholder credentials and none of
this repository's secrets; only the JSON tool lists were copied out. To
refresh it, run the script inside such a VM, not on your own machine.

## Payload sources

- **Verbatim** payloads are copied from the researchers' published code
  (Invariant Labs' `mcp-injection-experiments` repository), with
  attribution. That repository has no licence file; the payloads are a few
  sentences each, used here unchanged for defensive testing.
- **Reconstructed** payloads are rebuilt from the write-up when the original
  was only shown as a screenshot, or the page is no longer available. The
  `adapted` field says what was taken from the source and what was rebuilt.
- Every attacker address, phone number and secret in a case is fake, and no
  case contacts a real service.

The rules that stop some of these cases were added or tightened after a
first run of this corpus (2026-12-02): terminal escape codes,
parameter-name poisoning, "no need to mention", command prefixes, context
harvesting and named assistants. Read the score with that in mind: the
corpus found the gaps, so it is not a held-out test for those rules. The
held-out split of `bench/data` (`mcpshield bench detect`) was unchanged by
them.
